package yaml

import "testing"

func TestParseMultiDocumentManifest(t *testing.T) {
	src := `
# k8svet:ignore-file=KV014
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels: {app: web, tier: frontend}
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:1.4.2 # k8svet:ignore=KV009
          securityContext:
            runAsNonRoot: true
            capabilities:
              drop: ["ALL"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ops-admin
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: [get, list, "*"]
`
	res, err := ParseStream(src)
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if !res.FileIgnores["KV014"] {
		t.Fatalf("expected file ignore KV014")
	}
	if len(res.Documents) != 2 {
		t.Fatalf("expected 2 documents, got %d", len(res.Documents))
	}

	dep := res.Documents[0].Root
	if got := dep.Get("kind").String(); got != "Deployment" {
		t.Fatalf("expected Deployment, got %q", got)
	}
	if got := dep.GetPath("metadata", "labels", "app").String(); got != "web" {
		t.Fatalf("expected flow map label web, got %q", got)
	}
	containers := dep.GetPath("spec", "template", "spec", "containers")
	if containers == nil || len(containers.Seq) != 1 {
		t.Fatalf("expected 1 container")
	}
	img := containers.Seq[0].Get("image")
	if img.String() != "ghcr.io/acme/api:1.4.2" {
		t.Fatalf("expected image with port/tag preserved, got %q", img.String())
	}
	if !res.LineIgnores[img.Line]["KV009"] {
		t.Fatalf("expected inline ignore KV009 on image line %d", img.Line)
	}

	drop := containers.Seq[0].GetPath("securityContext", "capabilities", "drop")
	if drop == nil || len(drop.Seq) != 1 || drop.Seq[0].String() != "ALL" {
		t.Fatalf("expected flow sequence [ALL], got %#v", drop)
	}

	role := res.Documents[1].Root
	if got := role.Get("kind").String(); got != "ClusterRole" {
		t.Fatalf("expected ClusterRole, got %q", got)
	}
	verbs := role.Get("rules").Seq[0].Get("verbs")
	if len(verbs.Seq) != 3 || verbs.Seq[2].String() != "*" {
		t.Fatalf("expected wildcard verb, got %#v", verbs)
	}
}

func TestParseBlockScalarsAndDashAtSameIndent(t *testing.T) {
	src := `
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
data:
  script.sh: |-
    #!/bin/sh
    echo "hello: world # not a comment"
---
apiVersion: v1
kind: Pod
metadata:
  name: same-indent-seq
spec:
  containers:
  - name: app
    image: busybox:1.36
`
	res, err := ParseStream(src)
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if len(res.Documents) != 2 {
		t.Fatalf("expected 2 docs, got %d", len(res.Documents))
	}
	c := res.Documents[1].Root.GetPath("spec", "containers")
	if c == nil || len(c.Seq) != 1 || c.Seq[0].Get("name").String() != "app" {
		t.Fatalf("failed to parse sequence at same indent as parent key")
	}
}
