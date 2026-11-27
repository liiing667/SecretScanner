package scan

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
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

	return append(simpleSecrets, secrets...), nil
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
	// A context scoped to this scan only. Callers may pass a per-scan
	// cancellable context; otherwise fall back to the ScanContext so that
	// cancelling one scan never cancels an unrelated one.
	var scanCtx context.Context
	if ctx != nil {
		scanCtx = ctx.Context
	} else {
		scanCtx = context.Background()
	}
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

	// Buffer the results so that, when the scan is cancelled, the producer
	// can still hand over findings already identified instead of blocking on a
	// channel nobody drains. The consumer runs until the channel is closed,
	// therefore every secret written before cancellation is preserved.
	results := make(chan []output.SecretFound, 1)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Keep draining until the producer closes the channel: findings already
		// in the buffer (or in flight) must reach the per-scan report even if
		// the scan was cancelled.
		for secrets := range results {
			for _, secret := range secrets {
				outputFn(secret, scanID)
			}
		}
	}()
	genscan.ApplyScan(scanCtx, extract, func(f extractor.ExtractedFile) {
		// Stop producing new work as soon as this scan is cancelled.
		select {
		case <-scanCtx.Done():
			return
		default:
		}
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

		// Deliver findings unless the scan is cancelled. On cancellation the
		// buffered channel may still hold the last findings, which the consumer
		// drains; a non-blocking send here guarantees the producer can never
		// deadlock against a cancelled scan.
		select {
		case results <- s:
		case <-scanCtx.Done():
			return
		}
	})

	close(results)
	wg.Wait()

	return nil
}
