package jobs

import (
	"os"
	"path/filepath"
	"sync/atomic"
)

var (
	// scanLogRoot is the root directory holding per-scan result files.
	scanLogRoot = GetDfInstallDir() + "/var/log/fenced/secret-scan"
	// scanStatusRoot is the root directory holding per-scan status files.
	scanStatusRoot = GetDfInstallDir() + "/var/log/fenced/secret-scan-log"
	SecretScanDir  = "/"
)

const (
	HostMountDir = "/fenced/mnt/host"
)

// Scan lifecycle status values written to each scan's own status file.
const (
	ScanStatusStarting  = "STARTING"
	ScanStatusRunning   = "RUNNING"
	ScanStatusCompleted = "COMPLETED"
	ScanStatusCancelled = "CANCELLED"
	ScanStatusError     = "ERROR"
)

func init() {
	if os.Getenv("DF_SERVERLESS") == "true" {
		SecretScanDir = "/"
	} else {
		SecretScanDir = HostMountDir
	}
}

var (
	running_jobs_num atomic.Int32
)

func startScanJob() {
	running_jobs_num.Add(1)
}

func stopScanJob() {
	running_jobs_num.Add(-1)
}

func GetRunningJobCount() int32 {
	return running_jobs_num.Load()
}

// Per-scan file names. Every scan gets its own files keyed by its scan id so
// that concurrent scans can never write into each other's reports or status.
const (
	secretScanResultFileName = "secret_scan.log"
	secretScanStatusFileName = "secret_scan_log.log"
)

// ScanResultFilename returns the result report file path for a single scan.
func ScanResultFilename(scanID string) string {
	return filepath.Join(scanLogRoot, safeScanDir(scanID), secretScanResultFileName)
}

// ScanStatusFilename returns the status log file path for a single scan.
func ScanStatusFilename(scanID string) string {
	return filepath.Join(scanStatusRoot, safeScanDir(scanID), secretScanStatusFileName)
}

// safeScanDir confines per-scan files to their own subdirectory even if a
// scan id contains path separators or traversal sequences.
func safeScanDir(scanID string) string {
	name := filepath.Base(filepath.Clean("/" + scanID))
	if name == "." || name == string(filepath.Separator) || name == "" {
		name = "unknown-scan"
	}
	return name
}
