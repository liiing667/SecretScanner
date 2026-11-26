package scan

import (
	"strings"
	"testing"

	"github.com/deepfence/SecretScanner/signature"
)

const kubernetesManifestToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3QifQ.eyJpc3MiOiJrdWJlcm5ldGVzL3NlcnZpY2VhY2NvdW50Iiwia3ViZXJuZXRlcy5pby9zZXJ2aWNlYWNjb3VudC9uYW1lc3BhY2UiOiJkZWZhdWx0Iiwia3ViZXJuZXRlcy5pby9zZXJ2aWNlYWNjb3VudC9zZXJ2aWNlLWFjY291bnQubmFtZSI6ImFwcCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OmFwcCJ9.c2lnbmF0dXJl"

func TestScanFileNormalizesKubernetesServiceAccountToken(t *testing.T) {
	manifest := `apiVersion: v1
kind: Secret
metadata:
  name: token
type: kubernetes.io/service-account-token
stringData:
  token: ` + kubernetesManifestToken + "\n"

	secrets, err := scanFile(strings.NewReader(manifest),
		"/var/run/secrets/kubernetes.io/serviceaccount/token", "token", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var found int
	for _, secret := range secrets {
		if !signature.IsKubernetesServiceAccountTokenRule(secret.RuleName) {
			continue
		}
		found++
		if secret.PartToMatch != signature.ContentsPart {
			t.Fatalf("filename-only finding must be folded into the content finding, got part %q", secret.PartToMatch)
		}
		if secret.Severity != signature.KubernetesServiceAccountTokenSeverity {
			t.Fatalf("unexpected severity %q", secret.Severity)
		}
	}
	if found != 1 {
		t.Fatalf("expected one canonical finding, got %d: %#v", found, secrets)
	}
}
