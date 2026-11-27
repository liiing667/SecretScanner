package output

import (
	"strings"
	"testing"

	yout "github.com/deepfence/YaraHunter/pkg/output"
)

func locatorSecret() SecretFound {
	return SecretFound{
		LayerID:               "sha256:layer-locator",
		RuleID:                42,
		RuleName:              "AWS access key",
		PartToMatch:           "contents",
		Match:                 "AKIAIOSFODNN7EXAMPLE",
		Regex:                 `AKIA[0-9A-Z]{16}`,
		Severity:              "HIGH",
		SeverityScore:         9.2,
		PrintBufferStartIndex: 120,
		MatchFromByte:         7,
		MatchToByte:           27,
		CompleteFilename:      "/fenced/mnt/host/etc/aws/credentials",
		MatchedContents:       "aws_key=" + "AKIAIOSFODNN7EXAMPLE",
	}
}

func TestMaskSecretPreservesAssetLocationFields(t *testing.T) {
	original := locatorSecret()
	masked := MaskSecret(original)

	if masked.CompleteFilename != original.CompleteFilename {
		t.Fatalf("filename/locator removed: got %q want %q",
			masked.CompleteFilename, original.CompleteFilename)
	}
	if masked.LayerID != original.LayerID {
		t.Fatalf("layer locator removed: got %q want %q", masked.LayerID, original.LayerID)
	}
	if masked.PrintBufferStartIndex != original.PrintBufferStartIndex ||
		masked.MatchFromByte != original.MatchFromByte ||
		masked.MatchToByte != original.MatchToByte {
		t.Fatalf("asset offsets changed: %+v", masked)
	}
	if masked.RuleID != original.RuleID || masked.RuleName != original.RuleName ||
		masked.Regex != original.Regex || masked.PartToMatch != original.PartToMatch {
		t.Fatalf("rule identity changed: %+v", masked)
	}
	if len(masked.Match) != len(original.Match) {
		t.Fatalf("mask length %d must preserve original length %d for stable offsets",
			len(masked.Match), len(original.Match))
	}
	if strings.Contains(masked.Match, original.Match) || masked.Match == original.Match {
		t.Fatalf("secret was not masked: %q", masked.Match)
	}
	if strings.Contains(masked.MatchedContents, original.Match) {
		t.Fatalf("matched contents still contain raw secret: %q", masked.MatchedContents)
	}
	if !strings.Contains(masked.MatchedContents, strings.Repeat("*", len(original.Match))) {
		t.Fatalf("matched contents should contain same-length mask: %q", masked.MatchedContents)
	}

	// Masking must not mutate the caller's unmasked finding.
	if original.Match != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("input was mutated: %+v", original)
	}
}

func TestMaskSecretsCopiesAndPreservesSliceLength(t *testing.T) {
	in := []SecretFound{locatorSecret(), {CompleteFilename: "/second", Match: "token"}}
	out := MaskSecrets(in)

	if len(out) != len(in) {
		t.Fatalf("expected %d results, got %d", len(in), len(out))
	}
	if out[0].CompleteFilename != in[0].CompleteFilename ||
		out[1].CompleteFilename != "/second" {
		t.Fatalf("asset fields were not preserved: %#v", out)
	}
	if in[0].Severity != "HIGH" {
		t.Fatal("MaskSecrets normalized its input")
	}
	if out[0].Severity != HIGH {
		t.Fatalf("masked output severity = %q, want %q", out[0].Severity, HIGH)
	}
}

func TestMaskSecretPreservesLocationPartValues(t *testing.T) {
	filename := SecretFound{
		CompleteFilename: "/etc/ssl/private/server.pem",
		PartToMatch:      "filename",
		Match:            "server.pem",
		MatchedContents:  "server.pem",
		Severity:         "low",
	}
	got := MaskSecret(filename)
	if got.Match != "server.pem" || got.MatchedContents != "server.pem" {
		t.Fatalf("location metadata was masked: %#v", got)
	}
	if got.CompleteFilename != filename.CompleteFilename {
		t.Fatalf("filename lost: %#v", got)
	}
}

func TestSeverityNormalizationIsStable(t *testing.T) {
	cases := []struct {
		level string
		score float64
		want  string
	}{
		{"HIGH", 9.2, HIGH},
		{" High ", 7.5, HIGH},
		{"critical", 0, HIGH},
		{"MEDIUM", 5, MEDIUM},
		{"warning", 0, MEDIUM},
		{"LOW", 2.5, LOW},
		{"informational", 0, LOW},
		{"", 10, HIGH},
		{"", 7.5, MEDIUM},
		{"", 2.5, LOW},
		{"", 0, LOW},
	}

	var first string
	for i, tc := range cases {
		got, score := NormalizeSeverity(tc.level, tc.score)
		if got != tc.want {
			t.Fatalf("%d: NormalizeSeverity(%q, %.1f) = %q, want %q",
				i, tc.level, tc.score, got, tc.want)
		}
		if score < 0 || score > 10 {
			t.Fatalf("%d: normalized score out of range: %.2f", i, score)
		}

		// Repeated normalization and normalization of an already-canonical
		// result must be idempotent.
		again, againScore := NormalizeSeverity(got, score)
		if again != got || againScore != score {
			t.Fatalf("%d: normalization not idempotent: %q/%.2f -> %q/%.2f",
				i, got, score, again, againScore)
		}

		if tc.level == "HIGH" && tc.score == 9.2 {
			first = got
		}
	}

	secret := locatorSecret()
	masked := MaskSecret(secret)
	infoLevel, _ := NormalizeSeverity(HIGH, 9.2)
	if masked.Severity != first || infoLevel != first {
		t.Fatalf("severity differs between outputs: mask=%q conversion=%q canonical=%q",
			masked.Severity, infoLevel, first)
	}
}

func TestMaskedOutputWrappersPreserveAssetMetadata(t *testing.T) {
	secret := locatorSecret()
	dir := JSONDirSecretsOutput{
		DirName: "/real/asset/dir",
		Secrets: []SecretFound{secret},
	}
	maskedDir := dir.Masked()
	if maskedDir.DirName != dir.DirName ||
		maskedDir.Secrets[0].CompleteFilename != secret.CompleteFilename {
		t.Fatalf("directory asset metadata lost: %#v", maskedDir)
	}
	if dir.Secrets[0].Match != secret.Match {
		t.Fatal("wrapper Masked mutated original")
	}

	image := JSONImageSecretsOutput{
		ImageName:   "example:latest",
		ImageID:     "sha256:image",
		ContainerID: "container-id",
		Secrets:     []SecretFound{secret},
	}
	maskedImage := image.Masked()
	if maskedImage.ImageName != image.ImageName ||
		maskedImage.ImageID != image.ImageID ||
		maskedImage.ContainerID != image.ContainerID ||
		maskedImage.Secrets[0].LayerID != secret.LayerID {
		t.Fatalf("image asset metadata lost: %#v", maskedImage)
	}
}

func TestCountBySeverityUsesCanonicalLevel(t *testing.T) {
	counts := CountBySeverity([]SecretFound{
		{Severity: "HIGH", SeverityScore: 8},
		{Severity: "Medium", SeverityScore: 5},
		{Severity: "low", SeverityScore: 2},
	})
	if counts.Total != 3 || counts.High != 1 || counts.Medium != 1 || counts.Low != 1 {
		t.Fatalf("canonical severity was not counted: %+v", counts)
	}
}

func TestSecretToSecretInfoMasksButPreservesAssetLocation(t *testing.T) {
	const raw = "AKIAIOSFODNN7EXAMPLE"
	info := SecretToSecretInfo(yout.IOCFound{
		LayerID:          "layer-1",
		RuleName:         "aws-key",
		FileSeverity:     "HIGH",
		SeverityScore:    9.1,
		CompleteFilename: "/etc/aws/credentials",
		Matches: []yout.Match{{
			Data:   raw,
			Offset: 123,
		}},
	}, 0)

	if info.GetMatch().GetFullFilename() != "/etc/aws/credentials" {
		t.Fatalf("asset filename lost: %#v", info.GetMatch())
	}
	if info.ImageLayerId != "layer-1" {
		t.Fatalf("layer locator lost: %q", info.ImageLayerId)
	}
	if info.Match.StartingIndex != 123 {
		t.Fatalf("starting offset lost: %d", info.Match.StartingIndex)
	}
	if info.Match.MatchedContent == raw || strings.Contains(info.Match.MatchedContent, raw) {
		t.Fatalf("raw secret leaked into gRPC result: %q", info.Match.MatchedContent)
	}
	if len(info.Match.MatchedContent) != len(raw) {
		t.Fatalf("mask length = %d, want %d", len(info.Match.MatchedContent), len(raw))
	}
	if info.Severity.Level != HIGH || info.Severity.Score != 9.1 {
		t.Fatalf("severity not canonicalized consistently: %+v", info.Severity)
	}

	// An out-of-range match must not panic and must retain the filename.
	safe := SecretToSecretInfo(yout.IOCFound{CompleteFilename: "/safe"}, 3)
	if safe.GetMatch().GetFullFilename() != "/safe" {
		t.Fatalf("filename not preserved for missing match: %#v", safe)
	}

	// Historical callers passed SecretFound directly without a match index.
	legacy := SecretToSecretInfo(locatorSecret())
	if legacy.GetMatch().GetFullFilename() != locatorSecret().CompleteFilename {
		t.Fatalf("legacy conversion lost filename: %#v", legacy)
	}
	if strings.Contains(legacy.GetMatch().MatchedContent, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("legacy conversion leaked secret: %q", legacy.GetMatch().MatchedContent)
	}
	if legacy.Severity.Level != HIGH {
		t.Fatalf("legacy severity = %q", legacy.Severity.Level)
	}
}
