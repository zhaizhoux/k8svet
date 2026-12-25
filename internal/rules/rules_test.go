package rules

import (
	"testing"
)

func TestAuditDetectsAllRules(t *testing.T) {
	manifest := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-api
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: sock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: api
          image: nginx:latest
          env:
            - name: DB_PASSWORD
              value: "super-secret-123"
          securityContext:
            privileged: true
            runAsUser: 0
            capabilities:
              add: ["SYS_ADMIN"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: ["*"]
    resources: ["secrets"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-binding
roleRef:
  kind: ClusterRole
  name: cluster-admin
`
	findings, docs, err := Audit("deploy.yaml", manifest, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if docs != 3 {
		t.Fatalf("expected 3 k8s docs, got %d", docs)
	}

	got := make(map[string]bool)
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{
		"KV001", "KV002", "KV003", "KV004", "KV005",
		"KV006", "KV007", "KV008", "KV009", "KV010",
		"KV011", "KV012", "KV013", "KV014",
	} {
		if !got[want] {
			t.Errorf("expected rule %s to trigger, but it was missing (got: %v)", want, got)
		}
	}
}

func TestAuditCleanHardenedManifest(t *testing.T) {
	manifest := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-api
  namespace: payments
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: api
          image: ghcr.io/acme/payments:1.8.2@sha256:abcdef0123456789
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db-creds
                  key: password
            - name: TOKEN_URL
              value: "https://auth.internal/token"
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
`
	findings, docs, err := Audit("hardened.yaml", manifest, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if docs != 1 {
		t.Fatalf("expected 1 k8s doc, got %d", docs)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened manifest, got %d: %+v", len(findings), findings)
	}
}

func TestAuditInlineAndGlobalSuppressions(t *testing.T) {
	manifest := `
# k8svet:ignore-file=KV014
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-cleanup
spec:
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
          containers:
            - name: job
              image: registry.local:5000/cleanup # k8svet:ignore=KV009
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities:
                  drop: ["ALL"]
              resources:
                limits:
                  cpu: "100m"
                  memory: "128Mi"
`
	findings, _, err := Audit("cron.yaml", manifest, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings (CronJob skips KV012, inline ignores KV009, file ignores KV014), got: %+v", findings)
	}
}

func TestCheckMutableImage(t *testing.T) {
	cases := []struct {
		img  string
		want bool // true means flagged
	}{
		{"nginx", true},
		{"nginx:latest", true},
		{"localhost:5000/my-app", true},
		{"localhost:5000/my-app:latest", true},
		{"localhost:5000/my-app:1.2.3", false},
		{"ghcr.io/org/app@sha256:0123456789abcdef", false},
	}
	for _, tc := range cases {
		got := checkMutableImage(tc.img) != ""
		if got != tc.want {
			t.Errorf("checkMutableImage(%q) flagged=%v, want %v", tc.img, got, tc.want)
		}
	}
}
