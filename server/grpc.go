package server

import (
	"context"
	"fmt"
	"runtime/debug"

	"github.com/deepfence/SecretScanner/core"
	"github.com/deepfence/SecretScanner/jobs"
	"github.com/deepfence/SecretScanner/output"
	out "github.com/deepfence/YaraHunter/pkg/output"
	"github.com/deepfence/YaraHunter/pkg/server"
	pb "github.com/deepfence/agent-plugins-grpc/srcgo"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	//nolint:typecheck
)

type SecretGRPCServer struct {
	*server.GRPCScannerServer
	pb.UnimplementedSecretScannerServer
}

func (s *SecretGRPCServer) FindSecretInfo(c context.Context, r *pb.FindRequest) (*pb.FindResult, error) {
	// Reject incomplete scan requests up front: they must neither
	// crash the plugin nor start a scan with missing parameters.
	if r == nil {
		return nil, status.Error(codes.InvalidArgument, "find request must not be nil")
	}
	if r.GetScanId() == "" {
		return nil, status.Error(codes.InvalidArgument, "scan id must not be empty")
	}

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

	if container == "" && image == "" && path == "" {
		return nil, status.Error(codes.InvalidArgument, "scan target missing: one of container, image or path must be set")
	}

	yaraScanner, err := s.YaraRules.NewScanner()
	if err != nil {
		return &pb.FindResult{}, err
	}

	go func() {
		scanID := r.GetScanId()

		// The plugin must keep serving: a failing scan is not allowed to
		// take the process down, and none of its leftover state (scan map
		// entry, extracted image working directory on the host) may leak
		// into the next request.
		defer func() {
			if rec := recover(); rec != nil {
				log.Error().
					Str("scan_id", scanID).
					Interface("panic", rec).
					Bytes("stack", debug.Stack()).
					Msg("recovered from panic while scanning")
				if err := jobs.WriteSecretScanStatus("ERROR", scanID, fmt.Sprintf("scan aborted: %v", rec)); err != nil {
					log.Error().Err(err).Str("scan_id", scanID).Msg("failed to write scan status")
				}
			}

			s.ScanMap.Delete(scanID)

			if image != "" {
				tmpDir := core.GetTmpDirPath(image)
				if err := core.DeleteTmpDir(tmpDir); err != nil {
					log.Warn().Err(err).Str("dir", tmpDir).Str("scan_id", scanID).Msg("failed to delete scan working directory")
				}
			}
		}()

		log.Info().Interface("request", r).Msg("request to scan")

		server.DoScan(
			scanID,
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
				for i := range res.Matches {
					jobs.WriteSingleScanData(output.SecretToSecretInfo(res, i), scanID)
				}
			},
		)
	}()
	return &pb.FindResult{}, nil
}
