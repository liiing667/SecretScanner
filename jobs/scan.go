package jobs

import (
	"encoding/json"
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

// SanitizeFullFilename strips the host bind-mount prefix from a reported
// filename while honoring the real directory boundary. A sibling mount root
// such as /fenced/mnt/host-backup must keep its full path: rewriting it would
// make backup files appear to originate from the protected host root and
// corrupt both hit attribution and exclusion handling.
func SanitizeFullFilename(fullFilename string) string {
	if SecretScanDir != HostMountDir {
		return fullFilename
	}
	return RelativeToRoot(SecretScanDir, fullFilename)
}

func sanitizeSecretFilename(secret *pb.SecretInfo) {
	if secret == nil || secret.Match == nil {
		return
	}
	secret.GetMatch().FullFilename = SanitizeFullFilename(secret.GetMatch().GetFullFilename())
}
