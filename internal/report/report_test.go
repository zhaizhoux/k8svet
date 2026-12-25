package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/k8svet/internal/rules"
)

func TestReportFormats(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:      "KV001",
			Severity:    "critical",
			SeverityLvl: rules.SeverityCritical,
			File:        "deploy.yaml",
			Line:        14,
			Resource:    "Deployment/api",
			Container:   "web",
			Message:     "container runs with securityContext.privileged: true",
			Remediation: "Remove privileged: true.",
		},
	}
	s := BuildSummary(1, 1, findings)

	var tb bytes.Buffer
	if err := WriteTable(&tb, s); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}
	if !strings.Contains(tb.String(), "KV001") || !strings.Contains(tb.String(), "critical=1") {
		t.Fatalf("unexpected table output: %s", tb.String())
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, s); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	var parsed Summary
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if parsed.TotalFindings != 1 || parsed.Counts["critical"] != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed)
	}

	var sb bytes.Buffer
	if err := WriteSARIF(&sb, "0.1.0", s); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sb.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF output: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}
