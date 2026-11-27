package jobs

import (
	"encoding/json"
	"strings"
	"sync"

	pb "github.com/deepfence/agent-plugins-grpc/srcgo"
	"github.com/rs/zerolog/log"
)

var ScanMap sync.Map

type SecretScanDoc struct {
	*pb.SecretInfo
	ScanID string `json:"scan_id,omitempty"`
}

func writeMultiScanData(secrets []*pb.SecretInfo, scan_id string) {
	for _, secret := range secrets {
		sanitizeSecretFilename(secret)
		secretScanDoc := SecretScanDoc{
			SecretInfo: secret,
			ScanID:     scan_id,
		}
		byteJson, err := json.Marshal(secretScanDoc)
		if err != nil {
			log.Error().Err(err).Msg("Error marshalling json")
			continue
		}
		err = writeScanDataToFile(string(byteJson), scanFilename)
		if err != nil {
			log.Error().Err(err).Msg("Error in sending data to secretScanIndex")
			continue
		}
	}
}

func WriteSingleScanData(secret *pb.SecretInfo, scan_id string) {
	sanitizeSecretFilename(secret)
	secretScanDoc := SecretScanDoc{
		SecretInfo: secret,
		ScanID:     scan_id,
	}
	byteJson, err := json.Marshal(secretScanDoc)
	if err != nil {
		log.Error().Err(err).Msg("Error marshalling json")
		return
	}
	err = writeScanDataToFile(string(byteJson), scanFilename)
	if err != nil {
		log.Error().Err(err).Msg("Error in sending data to secretScanIndex")
		return
	}
}

// SanitizeFullFilename removes the host bind-mount prefix without touching an
// unrelated path that merely contains the same string.  The remaining path is
// still sufficient to locate the asset inside the scanned workload.
func SanitizeFullFilename(fullFilename string) string {
	if SecretScanDir != HostMountDir {
		return fullFilename
	}
	if fullFilename == HostMountDir {
		return ""
	}
	if strings.HasPrefix(fullFilename, HostMountDir+"/") {
		return fullFilename[len(HostMountDir):]
	}
	return fullFilename
}

func sanitizeFullFilename(fullFilename string) string {
	return SanitizeFullFilename(fullFilename)
}

func sanitizeSecretFilename(secret *pb.SecretInfo) {
	if secret == nil || secret.Match == nil {
		return
	}
	secret.Match.FullFilename = SanitizeFullFilename(secret.Match.FullFilename)
}
