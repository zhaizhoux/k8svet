package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDemoAndFormats(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--demo"}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1 on vulnerable demo, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "KV001") || !strings.Contains(out.String(), "KV005") {
		t.Fatalf("expected KV001 and KV005 in demo output, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--demo", "--format", "sarif", "--fail-on", "none"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit code 0 with --fail-on none, got %d", code)
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF from CLI: %v", err)
	}
}

func TestCLIStdinAndDirectory(t *testing.T) {
	clean := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ok
  namespace: prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
      containers:
        - name: app
          image: ghcr.io/acme/app:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "200m"
              memory: "128Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
`
	var out, errBuf bytes.Buffer
	code := run([]string{"-"}, strings.NewReader(clean), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on hardened stdin manifest, got %d:\n%s\n%s", code, out.String(), errBuf.String())
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deploy.yaml"), []byte(clean), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--format", "json", dir}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on clean directory, got %d", code)
	}
	if !strings.Contains(out.String(), `"total_findings": 0`) {
		t.Fatalf("expected 0 findings in JSON output, got:\n%s", out.String())
	}
}

func TestCLIListRulesAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--list-rules"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for --list-rules, got %d", code)
	}
	if !strings.Contains(out.String(), "KV014") {
		t.Fatalf("expected KV014 in rule catalog")
	}

	out.Reset()
	if code := run([]string{"--version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for --version, got %d", code)
	}
	if !strings.Contains(out.String(), version) {
		t.Fatalf("expected version %s in output, got %q", version, out.String())
	}
}
