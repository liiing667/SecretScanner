package signature

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/deepfence/SecretScanner/core"
	"github.com/deepfence/SecretScanner/output"
)

const (
	testKubernetesToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3QifQ.eyJpc3MiOiJrdWJlcm5ldGVzL3NlcnZpY2VhY2NvdW50Iiwia3ViZXJuZXRlcy5pby9zZXJ2aWNlYWNjb3VudC9uYW1lc3BhY2UiOiJkZWZhdWx0Iiwia3ViZXJuZXRlcy5pby9zZXJ2aWNlYWNjb3VudC9zZXJ2aWNlLWFjY291bnQubmFtZSI6ImFwcCIsImt1YmVybmV0ZXMuaW8vc2VydmljZWFjY291bnQvc2VydmljZS1hY2NvdW50LnVpZCI6IjEyMzQiLCJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDphcHAifQ.c2lnbmF0dXJl"
	testGenericJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIiwibmFtZSI6IkpvaG4ifQ.c2lnbmF0dXJl"
)

func kubernetesFindings(secrets []output.SecretFound) []output.SecretFound {
	var found []output.SecretFound
	for _, secret := range secrets {
		if IsKubernetesServiceAccountTokenRule(secret.RuleName) {
			found = append(found, secret)
		}
	}
	return found
}

func assertCanonicalKubernetesFinding(t *testing.T, secret output.SecretFound, part string) {
	t.Helper()
	if secret.RuleName != KubernetesServiceAccountTokenRule {
		t.Fatalf("unexpected rule identity %q", secret.RuleName)
	}
	if secret.Severity != KubernetesServiceAccountTokenSeverity ||
		secret.SeverityScore != KubernetesServiceAccountTokenSeverityScore {
		t.Fatalf("unexpected severity %q/%.2f", secret.Severity, secret.SeverityScore)
	}
	if secret.PartToMatch != part {
		t.Fatalf("unexpected context %q, want %q", secret.PartToMatch, part)
	}
}

func TestKubernetesServiceAccountTokenFile(t *testing.T) {
	path := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	secrets, err := MatchSimpleSignatures(strings.NewReader(testKubernetesToken), path, "token", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := kubernetesFindings(secrets)
	if len(found) != 1 {
		t.Fatalf("expected one Kubernetes token finding, got %d: %#v", len(found), secrets)
	}
	assertCanonicalKubernetesFinding(t, found[0], FilenamePart)
}

func TestKubernetesServiceAccountTokenRawContent(t *testing.T) {
	secrets, err := MatchPatternSignatures(
		strings.NewReader("prefix "+testKubernetesToken+" suffix"),
		"/tmp/credentials.txt", "credentials.txt", ".txt", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := kubernetesFindings(secrets)
	if len(found) != 1 {
		t.Fatalf("expected one Kubernetes token finding, got %d: %#v", len(found), secrets)
	}
	assertCanonicalKubernetesFinding(t, found[0], ContentsPart)
	if found[0].Match != testKubernetesToken {
		t.Fatalf("unexpected match %q", found[0].Match)
	}
}

func TestKubernetesServiceAccountTokenStringDataManifest(t *testing.T) {
	manifest := `apiVersion: v1
kind: Secret
metadata:
  name: app-token
type: kubernetes.io/service-account-token
stringData:
  token: ` + testKubernetesToken + "\n"
	secrets, err := MatchPatternSignatures(
		strings.NewReader(manifest), "/tmp/secret.yaml", "secret.yaml", ".yaml", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := kubernetesFindings(secrets)
	if len(found) != 1 {
		t.Fatalf("expected one Kubernetes token finding, got %d: %#v", len(found), secrets)
	}
	assertCanonicalKubernetesFinding(t, found[0], ContentsPart)
}

func TestKubernetesServiceAccountTokenDataManifest(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(testKubernetesToken))
	manifest := `apiVersion: v1
kind: Secret
metadata:
  name: app-token
type: kubernetes.io/service-account-token
data:
  token: ` + encoded + "\n"
	secrets, err := MatchPatternSignatures(
		strings.NewReader(manifest), "/tmp/secret.yaml", "secret.yaml", ".yaml", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := kubernetesFindings(secrets)
	if len(found) != 1 {
		t.Fatalf("expected one Kubernetes token finding, got %d: %#v", len(found), secrets)
	}
	assertCanonicalKubernetesFinding(t, found[0], ContentsPart)
	if found[0].Match != encoded {
		t.Fatalf("expected the encoded Secret value to be reported, got %q", found[0].Match)
	}
}

func TestNonKubernetesJWTIsNotReported(t *testing.T) {
	secrets, err := MatchPatternSignatures(
		strings.NewReader(`{"token": "`+testGenericJWT+`"}`),
		"/tmp/app.json", "app.json", ".json", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if found := kubernetesFindings(secrets); len(found) != 0 {
		t.Fatalf("generic JWT must not be reported as a Kubernetes token: %#v", found)
	}
}

func TestKubernetesServiceAccountTokenSeverityIsConsistent(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(testKubernetesToken))
	inputs := []struct {
		name     string
		path     string
		filename string
		contents string
		simple   bool
	}{
		{"token-file", "/var/run/secrets/kubernetes.io/serviceaccount/token", "token", testKubernetesToken, true},
		{"token-txt", "/tmp/token.txt", "token.txt", testKubernetesToken, true},
		{"raw", "/tmp/creds.txt", "creds.txt", testKubernetesToken, false},
		{"secret", "/tmp/secret.yaml", "secret.yaml", "kind: Secret\ntype: kubernetes.io/service-account-token\nstringData:\n  token: " + testKubernetesToken, false},
		{"encoded-secret", "/tmp/secret.yaml", "secret.yaml", "kind: Secret\ntype: kubernetes.io/service-account-token\ndata:\n  token: " + encoded, false},
	}

	var identity, severity string
	var score float64
	for _, input := range inputs {
		var secrets []output.SecretFound
		var err error
		if input.simple {
			secrets, err = MatchSimpleSignatures(strings.NewReader(input.contents), input.path, input.filename, "", "")
		} else {
			secrets, err = MatchPatternSignatures(strings.NewReader(input.contents), input.path, input.filename, "", "")
		}
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", input.name, err)
		}
		found := kubernetesFindings(secrets)
		if len(found) == 0 {
			t.Fatalf("%s: expected a Kubernetes token finding", input.name)
		}
		if found[0].RuleName != KubernetesServiceAccountTokenRule ||
			found[0].Severity != KubernetesServiceAccountTokenSeverity ||
			found[0].SeverityScore != KubernetesServiceAccountTokenSeverityScore {
			t.Fatalf("%s: finding was not canonical: %#v", input.name, found[0])
		}
		if identity == "" {
			identity, severity, score = found[0].RuleName, found[0].Severity, found[0].SeverityScore
			continue
		}
		if found[0].RuleName != identity || found[0].Severity != severity || found[0].SeverityScore != score {
			t.Fatalf("%s: inconsistent identity/severity: %q/%q/%.2f, want %q/%q/%.2f",
				input.name, found[0].RuleName, found[0].Severity, found[0].SeverityScore,
				identity, severity, score)
		}
	}
}

func TestCanonicalizeKubernetesServiceAccountTokenSignature(t *testing.T) {
	signature := canonicalizeKubernetesServiceAccountTokenSignature(core.ConfigSignature{
		Name:          "Kubernetes service account token",
		Part:          FilenamePart,
		Match:         "token",
		Severity:      "low",
		SeverityScore: 2.5,
	})
	if signature.Name != KubernetesServiceAccountTokenRule ||
		signature.Severity != KubernetesServiceAccountTokenSeverity ||
		signature.SeverityScore != KubernetesServiceAccountTokenSeverityScore {
		t.Fatalf("legacy rule was not normalized: %#v", signature)
	}

	signature = canonicalizeKubernetesServiceAccountTokenSignature(core.ConfigSignature{
		Name:  "Token file",
		Part:  FilenamePart,
		Match: "token",
	})
	if signature.Name != KubernetesServiceAccountTokenRule {
		t.Fatalf("filename token rule was not identified: %#v", signature)
	}
}
