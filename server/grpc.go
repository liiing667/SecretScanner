package server

import (
	"context"

	"github.com/deepfence/SecretScanner/jobs"
	"github.com/deepfence/SecretScanner/output"
	out "github.com/deepfence/YaraHunter/pkg/output"
	"github.com/deepfence/YaraHunter/pkg/server"
	pb "github.com/deepfence/agent-plugins-grpc/srcgo"
	"github.com/rs/zerolog/log"
	//nolint:typecheck
)

type SecretGRPCServer struct {
	*server.GRPCScannerServer
	pb.UnimplementedSecretScannerServer
}

func (s *SecretGRPCServer) FindSecretInfo(c context.Context, r *pb.FindRequest) (*pb.FindResult, error) {
	yaraScanner, err := s.YaraRules.NewScanner()
	if err != nil {
		return &pb.FindResult{}, err
	}

	// Each request gets its own isolated job: a dedicated context, result file
	// and status file. Concurrent scans therefore cannot mix findings, and
	// cancelling one job never cancels or corrupts another.
	job := jobs.NewScanJob(context.Background(), r.ScanId)
	job.Register()

	go func() {
		defer func() {
			job.Done()
			job.Unregister()
			log.Info().Str("scan_id", r.ScanId).
				Int("secrets", job.SecretCount()).Msg("scan finished")
		}()

		if err := job.WriteStatus(jobs.ScanStatusStarting, ""); err != nil {
			log.Error().Err(err).Str("scan_id", r.ScanId).Msg("failed to write scan status")
		}

		log.Info().Interface("request", r).Msg("request to scan")

		namespace := ""
		container := ""
		image := ""
		path := ""
		switch {
		case r.GetContainer() != nil:
			namespace = r.GetContainer().GetNamespace()
			container = r.GetContainer().GetId()
		case r.GetImage() != nil:
			image = r.GetImage().GetName()
		default:
			path = r.GetPath()
		}

		server.DoScan(
			r.ScanId,
			s.HostMountPath,
			s.ExtractorConfig,
			s.InactiveThreshold,
			&s.ScanMap,
			namespace,
			path,
			image,
			container,
			yaraScanner,
			func(res out.IOCFound, scanID string) {
				// Drop findings produced after this scan was cancelled so a
				// late callback can never resurrect a cancelled job's report.
				select {
				case <-job.Context().Done():
					return
				default:
				}
				for i := range res.Matches {
					job.WriteSecret(output.SecretToSecretInfo(res, i))
				}
			},
		)

		status := jobs.ScanStatusCompleted
		message := ""
		if job.Context().Err() != nil {
			status = jobs.ScanStatusCancelled
			message = "scan cancelled"
		}
		if err := job.WriteStatus(status, message); err != nil {
			log.Error().Err(err).Str("scan_id", r.ScanId).Msg("failed to write scan status")
		}
	}()
	return &pb.FindResult{}, nil
}
