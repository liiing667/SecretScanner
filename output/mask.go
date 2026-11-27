package output

import (
	"math"
	"strings"
)

// MaskCharacter replaces every byte of a redacted value.  Using a
// single-byte character keeps byte offsets stable for callers which still
// have the original start/end indices.
const MaskCharacter = '*'

// MaskedValue is a fixed, non-empty replacement useful when a caller wants a
// visible redaction marker instead of a length-preserving mask.
const MaskedValue = "********"

const (
	highSeverityDefaultScore   = 7.5
	mediumSeverityDefaultScore = 5.0
	lowSeverityDefaultScore    = 2.5
)

// SeverityLevelFromScore maps a numeric score to the three levels used by
// SecretScanner.  The thresholds intentionally match the historical rule
// scoring behaviour: 2.5 and 7.5 are the top of the low and medium bands.
func SeverityLevelFromScore(score float64) string {
	switch {
	case score > 7.5:
		return HIGH
	case score > 2.5:
		return MEDIUM
	default:
		return LOW
	}
}

// NormalizeSeverity canonicalizes a severity level and score.  All output
// paths must use this function so that "HIGH"/9, "high"/7.5 and an empty
// level accompanied by a high score do not produce different reports.
func NormalizeSeverity(level string, score float64) (string, float64) {
	normalized := normalizeSeverityLevel(level)

	if score < 0 || math.IsNaN(score) {
		score = 0
	}
	if score > 10 {
		score = 10
	}

	if normalized == "" {
		normalized = SeverityLevelFromScore(score)
	}
	if normalized != HIGH && normalized != MEDIUM && normalized != LOW {
		normalized = SeverityLevelFromScore(score)
	}
	if score == 0 {
		switch normalized {
		case HIGH:
			score = highSeverityDefaultScore
		case MEDIUM:
			score = mediumSeverityDefaultScore
		default:
			score = lowSeverityDefaultScore
		}
	}

	return normalized, math.Round(score*100) / 100
}

// CanonicalSeverity returns only the canonical severity label.
func CanonicalSeverity(level string, score float64) string {
	level, _ = NormalizeSeverity(level, score)
	return level
}

// NormalizeSeverityLevel canonicalizes common severity aliases.  Unknown
// labels are returned lower-cased; NormalizeSeverity then falls back to the
// numeric score when the result is not one of high/medium/low.
func NormalizeSeverityLevel(level string) string {
	return normalizeSeverityLevel(level)
}

// NormalizeSeverityString canonicalizes only the level and applies the
// default low score when no score is supplied.
func NormalizeSeverityString(level string) string {
	canonical, _ := NormalizeSeverity(level, 0)
	return canonical
}

func normalizeSeverity(level string) string {
	return normalizeSeverityLevel(level)
}

func normalizeSeverityLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "unknown", "unspecified":
		return ""
	case HIGH, "critical", "fatal", "severity_high", "4":
		return HIGH
	case MEDIUM, "moderate", "warning", "warn", "average", "severity_medium", "3":
		return MEDIUM
	case LOW, "informational", "info", "notice", "minor", "none", "severity_low", "1", "2":
		return LOW
	default:
		return strings.ToLower(strings.TrimSpace(level))
	}
}

// Normalize returns a canonicalized copy of the finding.
func (s SecretFound) Normalize() SecretFound {
	s.Severity, s.SeverityScore = NormalizeSeverity(s.Severity, s.SeverityScore)
	return s
}

// NormalizeInPlace canonicalizes the receiver and returns it for fluent use.
func (s *SecretFound) NormalizeInPlace() *SecretFound {
	if s == nil {
		return nil
	}
	s.Severity, s.SeverityScore = NormalizeSeverity(s.Severity, s.SeverityScore)
	return s
}

// Mask returns a redacted copy of the finding.  Every field that identifies
// the rule or the asset location is deliberately copied unchanged; only the
// secret value and the corresponding range in MatchedContents are masked.
func (s SecretFound) Mask() SecretFound {
	return MaskSecret(s)
}

// MaskSecret redacts secret material without discarding filename, layer,
// offsets, rule identity or severity metadata.
func MaskSecret(secret SecretFound) SecretFound {
	return maskSecret(secret)
}

func maskSecret(secret SecretFound) SecretFound {
	masked := secret.Normalize()

	// Filename/path/extension matches identify where the finding was made and
	// are not credential material.  Preserve those values verbatim; the full
	// asset locator is more useful than masking ".pem" or "token".
	if isLocationPart(secret.PartToMatch) {
		masked.Match = secret.Match
		masked.MatchedContents = secret.MatchedContents
		return masked
	}

	originalMatch := secret.Match

	masked.Match = MaskSecretValue(originalMatch)
	masked.MatchedContents = maskFindingContents(secret.MatchedContents,
		secret.MatchFromByte, secret.MatchToByte, originalMatch)

	return masked
}

func isLocationPart(part string) bool {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "filename", "path", "extension":
		return true
	default:
		return false
	}
}

// MaskSecretFound is an expressive alias for callers and tests.
func MaskSecretFound(secret SecretFound) SecretFound {
	return MaskSecret(secret)
}

// RedactSecret is an alias for MaskSecret.
func RedactSecret(secret SecretFound) SecretFound {
	return MaskSecret(secret)
}

// MaskSensitiveData is an alias for MaskSecret.
func MaskSensitiveData(secret SecretFound) SecretFound {
	return MaskSecret(secret)
}

// MaskSecrets returns redacted copies while leaving the input slice untouched.
func MaskSecrets(secrets []SecretFound) []SecretFound {
	masked := make([]SecretFound, len(secrets))
	for i := range secrets {
		masked[i] = MaskSecret(secrets[i])
	}
	return masked
}

// RedactSecrets is an alias for MaskSecrets.
func RedactSecrets(secrets []SecretFound) []SecretFound {
	return MaskSecrets(secrets)
}

// MaskResults is an alias for MaskSecrets.
func MaskResults(secrets []SecretFound) []SecretFound {
	return MaskSecrets(secrets)
}

// MaskSecretValue replaces a secret with the same number of asterisks.  Equal
// length means existing byte offsets and asset coordinates remain usable.
func MaskSecretValue(value string) string {
	if value == "" {
		return ""
	}
	return strings.Repeat(string(MaskCharacter), len(value))
}

// MaskString is an alias for MaskSecretValue.
func MaskString(value string) string {
	return MaskSecretValue(value)
}

func maskSecretValue(value string) string {
	return MaskSecretValue(value)
}

// RedactString is an alias for MaskSecretValue.
func RedactString(value string) string {
	return MaskSecretValue(value)
}

func maskFindingContents(contents string, from, to int, originalMatch string) string {
	if contents == "" {
		return ""
	}

	masked := maskByteRange(contents, from, to)

	// Defensive fallback for callers which only populated Match and did not
	// provide reliable relative offsets.  It also guarantees that the original
	// secret cannot survive due to an off-by-one or unit mismatch.
	if originalMatch != "" && strings.Contains(masked, originalMatch) {
		replacement := MaskSecretValue(originalMatch)
		masked = strings.ReplaceAll(masked, originalMatch, replacement)
	}

	return masked
}

func maskByteRange(value string, from, to int) string {
	if from < 0 {
		from = 0
	}
	if to > len(value) {
		to = len(value)
	}
	if from > len(value) {
		from = len(value)
	}
	if to < from {
		to = from
	}
	if from == to {
		return value
	}

	b := []byte(value)
	for i := from; i < to; i++ {
		b[i] = MaskCharacter
	}
	return string(b)
}

// Masked returns a copy of directory output with every finding redacted.
func (d JSONDirSecretsOutput) Masked() JSONDirSecretsOutput {
	d.Secrets = MaskSecrets(d.Secrets)
	return d
}

// Masked returns a copy of image output with every finding redacted.
func (i JSONImageSecretsOutput) Masked() JSONImageSecretsOutput {
	i.Secrets = MaskSecrets(i.Secrets)
	return i
}

// Normalized returns a copy with canonical severities.
func (d JSONDirSecretsOutput) Normalized() JSONDirSecretsOutput {
	for i := range d.Secrets {
		d.Secrets[i] = d.Secrets[i].Normalize()
	}
	return d
}

// Normalized returns a copy with canonical severities.
func (i JSONImageSecretsOutput) Normalized() JSONImageSecretsOutput {
	for j := range i.Secrets {
		i.Secrets[j] = i.Secrets[j].Normalize()
	}
	return i
}
