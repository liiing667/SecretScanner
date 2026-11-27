package jobs

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	pb "github.com/deepfence/agent-plugins-grpc/srcgo"
)

// withTempInstallDir redirects the per-scan output roots into a temp dir.
func withTempInstallDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("DF_INSTALL_DIR", dir)

	oldLogRoot, oldStatusRoot := scanLogRoot, scanStatusRoot
	scanLogRoot = filepath.Join(dir, "var/log/fenced/secret-scan")
	scanStatusRoot = filepath.Join(dir, "var/log/fenced/secret-scan-log")
	t.Cleanup(func() {
		scanLogRoot = oldLogRoot
		scanStatusRoot = oldStatusRoot
	})
	return dir
}

func newTestSecret(ruleName, filename string) *pb.SecretInfo {
	return &pb.SecretInfo{
		Rule: &pb.MatchRule{Name: ruleName},
		Match: &pb.Match{
			FullFilename:   filename,
			MatchedContent: "secret-value",
		},
	}
}

func readReportIDs(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open report %s: %v", path, err)
	}
	defer f.Close()

	var ids []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var doc SecretScanDoc
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("unmarshal report line: %v", err)
		}
		ids = append(ids, doc.ScanID)
	}
	return ids
}

// TestConcurrentScansUseIsolatedReports verifies that two scans running at the
// same time never write into each other's report or status files.
func TestConcurrentScansUseIsolatedReports(t *testing.T) {
	withTempInstallDir(t)

	const n = 200
	jobA := NewScanJob(t.Context(), "scan-A")
	jobB := NewScanJob(t.Context(), "scan-B")
	jobA.Register()
	jobB.Register()
	if got := GetRunningJobCount(); got != 2 {
		t.Fatalf("running job count = %d, want 2", got)
	}

	if jobA.resultFile == jobB.resultFile {
		t.Fatalf("two scans share the same result file: %s", jobA.resultFile)
	}
	if jobA.statusFile == jobB.statusFile {
		t.Fatalf("two scans share the same status file: %s", jobA.statusFile)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			jobA.WriteSecret(newTestSecret("rule-a", "/repo-a/file.txt"))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			jobB.WriteSecret(newTestSecret("rule-b", "/repo-b/file.txt"))
		}
	}()
	wg.Wait()

	idsA := readReportIDs(t, jobA.resultFile)
	idsB := readReportIDs(t, jobB.resultFile)

	if len(idsA) != n {
		t.Fatalf("scan A report has %d entries, want %d", len(idsA), n)
	}
	if len(idsB) != n {
		t.Fatalf("scan B report has %d entries, want %d", len(idsB), n)
	}
	for _, id := range idsA {
		if id != "scan-A" {
			t.Fatalf("scan A report contains foreign entry %q", id)
		}
	}
	for _, id := range idsB {
		if id != "scan-B" {
			t.Fatalf("scan B report contains foreign entry %q", id)
		}
	}

	if jobA.SecretCount() != n || jobB.SecretCount() != n {
		t.Fatalf("secret counts diverged: A=%d B=%d", jobA.SecretCount(), jobB.SecretCount())
	}

	// Registry lookup and unregister must be scoped to the individual scan.
	if _, ok := LookupScan("scan-A"); !ok {
		t.Fatal("scan-A missing from registry")
	}
	jobA.Unregister()
	jobB.Unregister()
	if got := GetRunningJobCount(); got != 0 {
		t.Fatalf("running job count after unregister = %d, want 0", got)
	}
	if _, ok := LookupScan("scan-A"); ok {
		t.Fatal("scan-A still present in registry after unregister")
	}
}

// TestCancellingOneScanDoesNotAffectOthers verifies cancellation is scoped to
// a single job and that the other job keeps running and keeps its findings.
func TestCancellingOneScanDoesNotAffectOthers(t *testing.T) {
	withTempInstallDir(t)

	jobA := NewScanJob(t.Context(), "cancel-A")
	jobB := NewScanJob(t.Context(), "cancel-B")

	if !CancelScan("cancel-A") {
		t.Fatal("expected CancelScan to find job A")
	}

	select {
	case <-jobA.Context().Done():
	default:
		t.Fatal("job A context should be cancelled")
	}
	select {
	case <-jobB.Context().Done():
		t.Fatal("job B context must stay active after cancelling job A")
	default:
	}

	if CancelScan("missing-scan") {
		t.Fatal("cancelling an unknown scan must report false")
	}

	// Job B must still accept findings after job A was cancelled.
	for i := 0; i < 50; i++ {
		jobB.WriteSecret(newTestSecret("rule-b", "/repo-b/file.txt"))
	}
	if got := jobB.SecretCount(); got != 50 {
		t.Fatalf("job B lost findings after sibling cancellation: %d", got)
	}
}

// TestCancelledScanRetainsAlreadyIdentifiedSecrets verifies findings written
// before cancellation remain in the scan's own report.
func TestCancelledScanRetainsAlreadyIdentifiedSecrets(t *testing.T) {
	withTempInstallDir(t)

	job := NewScanJob(t.Context(), "retain")
	job.Register()

	const before = 25
	for i := 0; i < before; i++ {
		job.WriteSecret(newTestSecret("rule", "/repo/file.txt"))
	}
	job.Cancel()
	job.Done()

	select {
	case <-job.DoneChannel():
	default:
		t.Fatal("Done should close the completion channel")
	}

	ids := readReportIDs(t, job.resultFile)
	if len(ids) != before {
		t.Fatalf("cancelled scan kept %d findings, want %d", len(ids), before)
	}

	if err := job.WriteStatus(ScanStatusCancelled, "scan cancelled"); err != nil {
		t.Fatalf("write status: %v", err)
	}
	if _, err := os.Stat(job.statusFile); err != nil {
		t.Fatalf("status file missing: %v", err)
	}
}

// TestStatusFilesAreIsolatedPerScan verifies status updates go to per-scan
// files and never overwrite a sibling scan's status.
func TestStatusFilesAreIsolatedPerScan(t *testing.T) {
	withTempInstallDir(t)

	jobA := NewScanJob(t.Context(), "status-A")
	jobB := NewScanJob(t.Context(), "status-B")

	if err := jobA.WriteStatus(ScanStatusRunning, ""); err != nil {
		t.Fatalf("status A: %v", err)
	}
	if err := jobB.WriteStatus(ScanStatusCompleted, "done"); err != nil {
		t.Fatalf("status B: %v", err)
	}

	dataA, err := os.ReadFile(jobA.statusFile)
	if err != nil {
		t.Fatalf("read status A: %v", err)
	}
	dataB, err := os.ReadFile(jobB.statusFile)
	if err != nil {
		t.Fatalf("read status B: %v", err)
	}

	if !strings.Contains(string(dataA), ScanStatusRunning) {
		t.Fatalf("status A file missing RUNNING: %s", dataA)
	}
	if strings.Contains(string(dataA), ScanStatusCompleted) {
		t.Fatalf("status A file leaked scan B state: %s", dataA)
	}
	if !strings.Contains(string(dataB), ScanStatusCompleted) {
		t.Fatalf("status B file missing COMPLETED: %s", dataB)
	}
}

func TestSafeScanDir(t *testing.T) {
	cases := map[string]string{
		"scan-1":          "scan-1",
		"../escape":       "escape",
		"/abs/path/id":    "id",
		"a/../../b":       "b",
		"":                "unknown-scan",
		".":               "unknown-scan",
		"/":               "unknown-scan",
		"normal_scan.123": "normal_scan.123",
	}
	for in, want := range cases {
		if got := safeScanDir(in); got != want {
			t.Errorf("safeScanDir(%q) = %q, want %q", in, got, want)
		}
	}
}
