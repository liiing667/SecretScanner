package scan

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/deepfence/SecretScanner/output"
	"github.com/deepfence/SecretScanner/signature"
	tasks "github.com/deepfence/golang_deepfence_sdk/utils/tasks"
	"github.com/deepfence/match-scanner/pkg/extractor"
	genscan "github.com/deepfence/match-scanner/pkg/scanner"

	cfg "github.com/deepfence/match-scanner/pkg/config"
	"github.com/rs/zerolog/log"
)

type ScanType int

const (
	DirScan ScanType = iota
	ImageScan
	ContainerScan
)

func ScanTypeString(st ScanType) string {
	switch st {
	case DirScan:
		return "host"
	case ImageScan:
		return "image"
	case ContainerScan:
		return "container"
	}
	return ""
}

func scanFile(contents io.ReadSeeker, relPath, fileName, fileExtension, layer string) ([]output.SecretFound, error) {

	simpleSecrets, err := signature.MatchSimpleSignatures(contents, relPath, fileName, fileExtension, layer)
	if err != nil {
		return nil, err
	}

	secrets, err := signature.MatchPatternSignatures(contents, relPath, fileName, fileExtension, layer)
	if err != nil {
		return nil, err
	}

	return normalizeKubernetesServiceAccountTokenFindings(append(simpleSecrets, secrets...)), nil
}

// normalizeKubernetesServiceAccountTokenFindings gives every report of the
// same Kubernetes service account token one identity and one severity.  When
// the token itself was found in the file contents, the filename-only finding
// for that file is redundant and is dropped.
func normalizeKubernetesServiceAccountTokenFindings(findings []output.SecretFound) []output.SecretFound {
	hasContentsMatch := false
	for _, finding := range findings {
		if signature.IsKubernetesServiceAccountTokenRule(finding.RuleName) &&
			finding.PartToMatch == signature.ContentsPart {
			hasContentsMatch = true
			break
		}
	}

	normalized := make([]output.SecretFound, 0, len(findings))
	seen := make(map[string]bool, len(findings))
	for _, finding := range findings {
		if !signature.IsKubernetesServiceAccountTokenRule(finding.RuleName) {
			// The legacy ".log" extension rule used to mask the identity of
			// token files such as token.log with a low-risk "Log file" hint.
			if hasContentsMatch && strings.EqualFold(finding.RuleName, "Log file") {
				continue
			}
			normalized = append(normalized, finding)
			continue
		}
		if hasContentsMatch && finding.PartToMatch != signature.ContentsPart {
			continue
		}
		finding.RuleName = signature.KubernetesServiceAccountTokenRule
		finding.Severity = signature.KubernetesServiceAccountTokenSeverity
		finding.SeverityScore = signature.KubernetesServiceAccountTokenSeverityScore
		key := fmt.Sprintf("%s|%s|%d|%d", finding.RuleName, finding.PartToMatch,
			finding.MatchFromByte, finding.MatchToByte)
		if seen[key] {
			continue
		}
		seen[key] = true
		normalized = append(normalized, finding)
	}
	return normalized
}

func Scan(ctx *tasks.ScanContext,
	stype ScanType,
	filters cfg.Filters,
	namespace, id, scanID string,
	outputFn func(output.SecretFound, string)) error {
	var (
		extract extractor.FileExtractor
		err     error
	)
	switch stype {
	case DirScan:
		extract, err = extractor.NewDirectoryExtractor(filters, id, true)
	case ImageScan:
		extract, err = extractor.NewImageExtractor(filters, namespace, id)
	case ContainerScan:
		extract, err = extractor.NewContainerExtractor(filters, namespace, id)
	default:
		err = fmt.Errorf("invalid request")
	}
	if err != nil {
		return err
	}
	defer extract.Close()

	// results has to be 1 element max
	// to avoid overwriting the buffer entries
	results := make(chan []output.SecretFound)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for secrets := range results {
			for _, secret := range secrets {
				outputFn(secret, scanID)
			}
		}
	}()
	genscan.ApplyScan(ctx.Context, extract, func(f extractor.ExtractedFile) {
		if ctx != nil {
			err := ctx.Checkpoint("scan_phase")
			if err != nil {
				return
			}
		}
		log.Debug().Str("file", f.Filename).Msg("Scanning file")
		s, err := scanFile(f.Content, f.Filename, filepath.Base(f.Filename), filepath.Ext(f.Filename), "")
		if err != nil {
			log.Info().Err(err).Str("file", f.Filename).Msg("error scanning file")
		}

		results <- s
	})

	close(results)
	wg.Wait()

	return nil
}
