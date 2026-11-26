package signature

import (
	"bytes"
	"encoding/base64"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/deepfence/SecretScanner/core"
	"github.com/deepfence/SecretScanner/output"
)

// Kubernetes service account tokens are credentials, not just files with an
// interesting name.  They are JWTs, and the same token can be found either as
// the mounted in-cluster token file (literally named "token") or embedded in a
// Kubernetes Secret/kubeconfig manifest.  All of those forms describe the same
// credential, so they are reported with one rule identity and one severity.
const (
	KubernetesServiceAccountTokenRule          = "Kubernetes service account token"
	KubernetesServiceAccountTokenSeverity      = "high"
	KubernetesServiceAccountTokenSeverityScore = 7.5
	KubernetesServiceAccountTokenRuleID        = -1

	// KubernetesServiceAccountTokenRegex is the signature reported for a
	// content match.  Detection additionally validates the JWT claims.
	KubernetesServiceAccountTokenRegex = `eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}`
	// KubernetesServiceAccountTokenFilenameRegex is the signature reported
	// for the well-known mounted token file.
	KubernetesServiceAccountTokenFilenameRegex = `(?i)(^|[._/-])token([._-]|$)`
)

const (
	kubernetesTokenProbeBytes = 64 << 10
	kubernetesTokenMaxBytes   = 8 << 20
	kubernetesBase64MaxBytes  = 16 << 10
)

var (
	kubernetesJWTRegexp     = regexp.MustCompile(KubernetesServiceAccountTokenRegex)
	kubernetesTokenKey      = regexp.MustCompile(`(?im)^[ \t]*(?:-[ \t]*)?["']?token["']?[ \t]*:[ \t]*["']?([^\s"']{8,})["']?[ \t]*$`)
	kubernetesTokenFilename = regexp.MustCompile(`(?i)(^|[._-])token([._-]|$)`)
)

type kubernetesTokenMatch struct {
	start int
	end   int
	match string
}

// IsKubernetesServiceAccountTokenRule reports whether name identifies the
// canonical Kubernetes service account token rule.
func IsKubernetesServiceAccountTokenRule(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(n, "kubernetes service account token") ||
		strings.HasPrefix(n, "k8s service account token")
}

// canonicalizeKubernetesServiceAccountTokenSignature gives every rule that
// describes a Kubernetes service account token the same identity and severity.
// In particular, the historical filename-only rule ("token" / low) and a
// content rule for the JWT must not disagree about the same credential.
func canonicalizeKubernetesServiceAccountTokenSignature(signature core.ConfigSignature) core.ConfigSignature {
	if IsKubernetesServiceAccountTokenRule(signature.Name) ||
		(signature.Part == FilenamePart && strings.EqualFold(strings.TrimSpace(signature.Match), "token")) {
		signature.Name = KubernetesServiceAccountTokenRule
		signature.Severity = KubernetesServiceAccountTokenSeverity
		signature.SeverityScore = KubernetesServiceAccountTokenSeverityScore
	}
	return signature
}

// MatchKubernetesServiceAccountTokenFilename detects the well-known mounted
// service account token file.  It deliberately relies on the path/name, so a
// token file is reported even when its contents cannot be interpreted (for
// example, an opaque token from an older cluster).
func MatchKubernetesServiceAccountTokenFilename(path, filename string) (output.SecretFound, bool) {
	if !isKubernetesServiceAccountTokenPath(path, filename) {
		return output.SecretFound{}, false
	}
	match := kubernetesTokenBase(path, filename)
	if match == "" || match == "." || match == "/" {
		return output.SecretFound{}, false
	}
	return newKubernetesServiceAccountTokenFinding(path, FilenamePart, match, 0, len(match)), true
}

func isKubernetesServiceAccountTokenPath(path, filename string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(p, "secrets/kubernetes.io/serviceaccount/token") {
		return true
	}
	if isTokenLikeFilename(kubernetesTokenBase(path, filename)) {
		return true
	}
	return false
}

func kubernetesTokenBase(path, filename string) string {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(filename)))
	if base == "" || base == "." || base == "/" {
		base = strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	}
	return base
}

func isTokenLikeFilename(base string) bool {
	return base == "token" || kubernetesTokenFilename.MatchString(base)
}

func newKubernetesServiceAccountTokenFinding(path, part, match string, from, to int) output.SecretFound {
	regex := KubernetesServiceAccountTokenRegex
	if part == FilenamePart {
		regex = KubernetesServiceAccountTokenFilenameRegex
	}
	// MatchFromByte/MatchToByte are relative to MatchedContents, which is the
	// matched substring rather than the whole file.
	if from < 0 || to > len(match) || from > to {
		from, to = 0, len(match)
	}
	return output.SecretFound{
		RuleID:           KubernetesServiceAccountTokenRuleID,
		RuleName:         KubernetesServiceAccountTokenRule,
		PartToMatch:      part,
		Match:            match,
		MatchedContents:  match,
		Regex:            regex,
		Severity:         KubernetesServiceAccountTokenSeverity,
		SeverityScore:    KubernetesServiceAccountTokenSeverityScore,
		MatchFromByte:    from,
		MatchToByte:      to,
		CompleteFilename: path,
	}
}

// readKubernetesTokenContent reads enough of contents to find a service
// account token and restores the reader for the regular signature matchers.
// Most files do not contain any of the probe markers and are not read in full.
func readKubernetesTokenContent(contents io.ReadSeeker) []byte {
	if contents == nil {
		return nil
	}
	if _, err := contents.Seek(0, io.SeekStart); err != nil {
		return nil
	}

	probe := make([]byte, kubernetesTokenProbeBytes)
	n, _ := io.ReadFull(contents, probe)
	probe = probe[:n]
	full := false
	for _, marker := range [][]byte{
		[]byte("eyJ"), []byte("ZXlK"), []byte("service-account-token"),
		[]byte("kubernetes.io"),
	} {
		if bytes.Contains(probe, marker) {
			full = true
			break
		}
	}

	var data []byte
	if full {
		remaining, _ := io.ReadAll(io.LimitReader(contents, kubernetesTokenMaxBytes-int64(n)))
		data = append(probe, remaining...)
	} else {
		data = probe
	}
	_, _ = contents.Seek(0, io.SeekStart)
	return data
}

// findKubernetesServiceAccountTokenMatches locates a service account token in
// raw form, in a YAML/JSON manifest, or as base64-encoded Secret data.
func findKubernetesServiceAccountTokenMatches(data []byte, path, filename string) []kubernetesTokenMatch {
	if len(data) == 0 {
		return nil
	}

	context := isKubernetesServiceAccountContext(data, path, filename)
	var matches []kubernetesTokenMatch
	seen := make(map[[2]int]bool)
	add := func(start, end int) {
		if start < 0 || end <= start || end > len(data) {
			return
		}
		key := [2]int{start, end}
		if seen[key] {
			return
		}
		seen[key] = true
		matches = append(matches, kubernetesTokenMatch{
			start: start,
			end:   end,
			match: string(data[start:end]),
		})
	}

	for _, loc := range kubernetesJWTRegexp.FindAllIndex(data, -1) {
		token := data[loc[0]:loc[1]]
		if context || isKubernetesServiceAccountJWT(token) {
			add(loc[0], loc[1])
		}
	}

	for _, loc := range findBase64JWTs(data) {
		decoded, ok := decodeBase64Token(data[loc[0]:loc[1]])
		if !ok {
			continue
		}
		if jwt := kubernetesJWTRegexp.Find(decoded); jwt != nil &&
			(context || isKubernetesServiceAccountJWT(jwt)) {
			add(loc[0], loc[1])
		}
	}

	// A Secret of type kubernetes.io/service-account-token may contain an
	// opaque or otherwise non-JWT token.  In that explicit context, a token:
	// value is still the same credential.
	if context {
		for _, loc := range kubernetesTokenKey.FindAllSubmatchIndex(data, -1) {
			if len(loc) < 4 {
				continue
			}
			add(loc[2], loc[3])
		}
	}

	return matches
}

func isKubernetesServiceAccountContext(data []byte, path, filename string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(p, "secrets/kubernetes.io/serviceaccount") ||
		strings.Contains(p, "serviceaccount/token") {
		return true
	}
	if isTokenLikeFilename(kubernetesTokenBase(path, filename)) {
		return true
	}

	lower := strings.ToLower(string(data))
	isSecret := strings.Contains(lower, "kind: secret") ||
		strings.Contains(lower, `"kind":"secret"`) ||
		strings.Contains(lower, `"kind": "secret"`)
	isServiceAccountToken := strings.Contains(lower, "kubernetes.io/service-account-token") ||
		strings.Contains(lower, "service-account-token") ||
		strings.Contains(lower, "kubernetes.io/serviceaccount")
	return isSecret && isServiceAccountToken
}

func isKubernetesServiceAccountJWT(token []byte) bool {
	parts := bytes.Split(token, []byte("."))
	if len(parts) < 2 {
		return false
	}
	payload, ok := decodeBase64Token(parts[1])
	if !ok {
		return false
	}
	s := string(payload)
	return strings.Contains(s, `"kubernetes.io"`) ||
		strings.Contains(s, "kubernetes/serviceaccount") ||
		strings.Contains(s, "system:serviceaccount:") ||
		strings.Contains(s, "serviceaccount/namespace") ||
		strings.Contains(s, "serviceaccount/service-account")
}

func findBase64JWTs(data []byte) [][2]int {
	var matches [][2]int
	needle := []byte("ZXlK") // base64("eyJ"), the start of a JWT header
	for offset := 0; offset < len(data); {
		i := bytes.Index(data[offset:], needle)
		if i < 0 {
			break
		}
		start := offset + i
		end := start + len(needle)
		for start > 0 && isBase64TokenByte(data[start-1]) {
			start--
		}
		for end < len(data) && isBase64TokenByte(data[end]) {
			end++
		}
		if end-start >= 40 && end-start <= kubernetesBase64MaxBytes {
			matches = append(matches, [2]int{start, end})
		}
		offset = end
	}
	return matches
}

func isBase64TokenByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}

func decodeBase64Token(token []byte) ([]byte, bool) {
	token = bytes.TrimSpace(token)
	if len(token) == 0 {
		return nil, false
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, encoding := range encodings {
		if decoded, err := encoding.DecodeString(string(token)); err == nil {
			return decoded, true
		}
	}
	return nil, false
}
