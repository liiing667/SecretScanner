package jobs

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	pb "github.com/deepfence/agent-plugins-grpc/srcgo"
	"github.com/rs/zerolog/log"
)

// ScanMap keeps track of every running scan keyed by its scan id. It is only
// used for bookkeeping/cancellation; scan data itself never lives here.
var ScanMap sync.Map

// SecretScanDoc is the on-disk representation of a single secret finding.
type SecretScanDoc struct {
	*pb.SecretInfo
	ScanID string `json:"scan_id,omitempty"`
}

// ScanJob holds all state that belongs to a single scan. All mutable state is
// owned by the job itself instead of package-level globals, so concurrent
// scans (and cancellation of any one of them) can never affect another scan's
// report, status or lifecycle.
type ScanJob struct {
	scanID string

	// resultFile/statusFile are unique to this scan.
	resultFile string
	statusFile string

	// writeMu serializes writes to the job's own files.
	writeMu sync.Mutex

	// cancel stops only this scan's context.
	ctx    context.Context
	cancel context.CancelFunc

	// secretCount tracks findings already flushed to this scan's report.
	secretCountMu sync.Mutex
	secretCount   int

	doneOnce sync.Once
	doneCh   chan struct{}
}

// NewScanJob creates an isolated scan job with its own cancellable context and
// its own result and status files.
func NewScanJob(parent context.Context, scanID string) *ScanJob {
	ctx, cancel := context.WithCancel(parent)
	return &ScanJob{
		scanID:     scanID,
		resultFile: ScanResultFilename(scanID),
		statusFile: ScanStatusFilename(scanID),
		ctx:        ctx,
		cancel:     cancel,
		doneCh:     make(chan struct{}),
	}
}

// Register stores the job in the global registry and marks a scan as running.
func (j *ScanJob) Register() {
	ScanMap.Store(j.scanID, j)
	startScanJob()
}

// Unregister removes the job from the registry and marks it as finished.
func (j *ScanJob) Unregister() {
	ScanMap.Delete(j.scanID)
	stopScanJob()
}

// ScanID returns the job's scan id.
func (j *ScanJob) ScanID() string {
	return j.scanID
}

// Context returns the context bound to this scan only.
func (j *ScanJob) Context() context.Context {
	return j.ctx
}

// Cancel requests cancellation of this scan alone. Other scans are untouched.
func (j *ScanJob) Cancel() {
	j.cancel()
}

// Done marks the job as finished and releases its context. It is safe to call
// multiple times and from multiple goroutines.
func (j *ScanJob) Done() {
	j.doneOnce.Do(func() {
		j.cancel()
		close(j.doneCh)
	})
}

// DoneChannel is closed once the job has finished.
func (j *ScanJob) DoneChannel() <-chan struct{} {
	return j.doneCh
}

// SecretCount returns the number of findings already written to this scan.
func (j *ScanJob) SecretCount() int {
	j.secretCountMu.Lock()
	defer j.secretCountMu.Unlock()
	return j.secretCount
}

// normalizePath strips the host mount prefix from the finding's file name.
func normalizePath(secret *pb.SecretInfo) {
	if SecretScanDir == HostMountDir {
		secret.GetMatch().FullFilename = strings.Replace(
			secret.GetMatch().GetFullFilename(), SecretScanDir, "", 1)
	}
}

// WriteSecret appends a single finding to this scan's own report file.
func (j *ScanJob) WriteSecret(secret *pb.SecretInfo) {
	if secret == nil {
		return
	}
	normalizePath(secret)

	doc := SecretScanDoc{
		SecretInfo: secret,
		ScanID:     j.scanID,
	}
	byteJSON, err := json.Marshal(doc)
	if err != nil {
		log.Error().Err(err).Msg("Error marshalling json")
		return
	}

	j.writeMu.Lock()
	defer j.writeMu.Unlock()
	if err := writeScanDataToFile(string(byteJSON), j.resultFile); err != nil {
		log.Error().Err(err).Str("scan_id", j.scanID).
			Msg("Error in sending data to secretScanIndex")
		return
	}

	j.secretCountMu.Lock()
	j.secretCount++
	j.secretCountMu.Unlock()
}

// WriteStatus records a status transition for this scan in its own status file.
func (j *ScanJob) WriteStatus(status, message string) error {
	doc := map[string]interface{}{
		"scan_id":      j.scanID,
		"scan_status":  status,
		"scan_message": message,
	}
	byteJSON, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	j.writeMu.Lock()
	defer j.writeMu.Unlock()
	return writeScanDataToFile(string(byteJSON), j.statusFile)
}

// LookupScan returns the registered job for the given scan id, if any.
func LookupScan(scanID string) (*ScanJob, bool) {
	value, ok := ScanMap.Load(scanID)
	if !ok {
		return nil, false
	}
	job, ok := value.(*ScanJob)
	return job, ok
}

// CancelScan cancels only the scan identified by scanID. A missing scan is not
// an error and affects no other scan.
func CancelScan(scanID string) bool {
	job, ok := LookupScan(scanID)
	if !ok {
		return false
	}
	job.Cancel()
	return true
}
