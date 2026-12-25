package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zhaizhoux/k8svet/internal/rules"
)

// Summary aggregates findings across scanned manifests.
type Summary struct {
	FilesScanned     int             `json:"files_scanned"`
	ResourcesScanned int             `json:"resources_scanned"`
	TotalFindings    int             `json:"total_findings"`
	Counts           map[string]int  `json:"counts"`
	Findings         []rules.Finding `json:"findings"`
}

// BuildSummary constructs a Summary with severity counts.
func BuildSummary(files, resources int, findings []rules.Finding) Summary {
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}
	for _, f := range findings {
		counts[f.Severity]++
	}
	if findings == nil {
		findings = []rules.Finding{}
	}
	return Summary{
		FilesScanned:     files,
		ResourcesScanned: resources,
		TotalFindings:    len(findings),
		Counts:           counts,
		Findings:         findings,
	}
}

// WriteTable renders a human-readable report.
func WriteTable(w io.Writer, s Summary) error {
	if len(s.Findings) == 0 {
		_, err := fmt.Fprintf(w, "k8svet: PASS — 0 findings across %d file(s), %d resource(s)\n", s.FilesScanned, s.ResourcesScanned)
		return err
	}

	for _, f := range s.Findings {
		target := f.Resource
		if f.Container != "" {
			target += " (" + f.Container + ")"
		}
		if _, err := fmt.Fprintf(w, "%s:%d  %-8s  %s  [%s] %s\n",
			f.File, f.Line, strings.ToUpper(f.Severity), f.RuleID, target, f.Message); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    fix: %s\n", f.Remediation); err != nil {
			return err
		}
	}

	_, err := fmt.Fprintf(w, "\nSummary: %d finding(s) across %d file(s), %d resource(s) (critical=%d, high=%d, medium=%d, low=%d)\n",
		s.TotalFindings, s.FilesScanned, s.ResourcesScanned,
		s.Counts["critical"], s.Counts["high"], s.Counts["medium"], s.Counts["low"])
	return err
}

// WriteJSON renders indented JSON output.
func WriteJSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// WriteSARIF renders SARIF 2.1.0 compatible with GitHub Code Scanning.
func WriteSARIF(w io.Writer, version string, s Summary) error {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
		FullDescription  sarifMsg `json:"fullDescription"`
		Help             sarifMsg `json:"help"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifPhysicalLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
		Region           sarifRegion      `json:"region"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysicalLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}

	sarifRules := make([]sarifRule, 0, len(rules.Catalog))
	for _, r := range rules.Catalog {
		sarifRules = append(sarifRules, sarifRule{
			ID:               r.ID,
			Name:             r.Title,
			ShortDescription: sarifMsg{Text: r.Title},
			FullDescription:  sarifMsg{Text: r.Description},
			Help:             sarifMsg{Text: r.Remediation},
		})
	}

	sarifResults := make([]sarifResult, 0, len(s.Findings))
	for _, f := range s.Findings {
		level := "warning"
		if f.SeverityLvl >= rules.SeverityHigh {
			level = "error"
		} else if f.SeverityLvl == rules.SeverityLow {
			level = "note"
		}
		msg := fmt.Sprintf("[%s] %s", f.Resource, f.Message)
		if f.Container != "" {
			msg = fmt.Sprintf("[%s (%s)] %s", f.Resource, f.Container, f.Message)
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		sarifResults = append(sarifResults, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMsg{Text: msg},
			Locations: []sarifLoc{
				{
					PhysicalLocation: sarifPhysicalLoc{
						ArtifactLocation: sarifArtifactLoc{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "k8svet",
						"version":        version,
						"informationUri": "https://github.com/zhaizhoux/k8svet",
						"rules":          sarifRules,
					},
				},
				"results": sarifResults,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
