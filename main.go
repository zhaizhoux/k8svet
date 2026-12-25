package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zhaizhoux/k8svet/internal/report"
	"github.com/zhaizhoux/k8svet/internal/rules"
)

const version = "0.1.0"

const demoManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: api
          image: ghcr.io/acme/checkout:latest
          env:
            - name: STRIPE_API_KEY
              value: "demo-hardcoded-api-key-value"
          securityContext:
            privileged: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: checkout-ops
roleRef:
  kind: ClusterRole
  name: cluster-admin
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("k8svet", flag.ContinueOnError)
	fl.SetOutput(stderr)

	format := fl.String("format", "table", "Output format: table, json, sarif")
	failOn := fl.String("fail-on", "high", "Exit 1 if findings >= severity: low, medium, high, critical, none")
	ignore := fl.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. KV013,KV014)")
	listRules := fl.Bool("list-rules", false, "Print all built-in rules and exit")
	demo := fl.Bool("demo", false, "Run against a built-in vulnerable Kubernetes manifest")
	showVersion := fl.Bool("version", false, "Print k8svet version and exit")

	fl.Usage = func() {
		fmt.Fprintf(stderr, "Usage: k8svet [flags] [path...]\n\n")
		fmt.Fprintf(stderr, "Zero-dependency Kubernetes manifest security & reliability linter.\n")
		fmt.Fprintf(stderr, "Pass '-' to read multi-document YAML from stdin (e.g. helm template . | k8svet -).\n\n")
		fl.PrintDefaults()
	}

	if err := fl.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "k8svet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range rules.Catalog {
			fmt.Fprintf(stdout, "%-6s  %-8s  %-40s  %s\n", r.ID, strings.ToUpper(r.Severity.String()), r.Title, r.Description)
		}
		return 0
	}

	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	if fmtMode != "table" && fmtMode != "json" && fmtMode != "sarif" {
		fmt.Fprintf(stderr, "k8svet: invalid --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}

	var threshold rules.Severity
	failEnabled := true
	if strings.EqualFold(strings.TrimSpace(*failOn), "none") {
		failEnabled = false
	} else {
		sev, ok := rules.ParseSeverity(*failOn)
		if !ok {
			fmt.Fprintf(stderr, "k8svet: invalid --fail-on %q (expected low, medium, high, critical, or none)\n", *failOn)
			return 2
		}
		threshold = sev
	}

	opts := rules.Options{IgnoreRules: make(map[string]bool)}
	for _, id := range strings.Split(*ignore, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			opts.IgnoreRules[id] = true
		}
	}

	var allFindings []rules.Finding
	filesScanned := 0
	resourcesScanned := 0

	if *demo {
		findings, docs, err := rules.Audit("demo/checkout-api.yaml", demoManifest, opts)
		if err != nil {
			fmt.Fprintf(stderr, "k8svet: %v\n", err)
			return 2
		}
		allFindings = append(allFindings, findings...)
		filesScanned = 1
		resourcesScanned = docs
	} else {
		targets := fl.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		for _, target := range targets {
			if target == "-" {
				data, err := io.ReadAll(stdin)
				if err != nil {
					fmt.Fprintf(stderr, "k8svet: failed reading stdin: %v\n", err)
					return 2
				}
				findings, docs, err := rules.Audit("<stdin>", string(data), opts)
				if err != nil {
					fmt.Fprintf(stderr, "k8svet: %v\n", err)
					return 2
				}
				allFindings = append(allFindings, findings...)
				filesScanned++
				resourcesScanned += docs
				continue
			}

			files, err := collectYAMLFiles(target)
			if err != nil {
				fmt.Fprintf(stderr, "k8svet: %v\n", err)
				return 2
			}
			for _, f := range files {
				data, err := os.ReadFile(f)
				if err != nil {
					fmt.Fprintf(stderr, "k8svet: %v\n", err)
					return 2
				}
				findings, docs, err := rules.Audit(f, string(data), opts)
				if err != nil {
					fmt.Fprintf(stderr, "k8svet: %v\n", err)
					return 2
				}
				if docs > 0 {
					filesScanned++
					resourcesScanned += docs
					allFindings = append(allFindings, findings...)
				}
			}
		}
	}

	summary := report.BuildSummary(filesScanned, resourcesScanned, allFindings)
	var writeErr error
	switch fmtMode {
	case "table":
		writeErr = report.WriteTable(stdout, summary)
	case "json":
		writeErr = report.WriteJSON(stdout, summary)
	case "sarif":
		writeErr = report.WriteSARIF(stdout, version, summary)
	}
	if writeErr != nil {
		fmt.Fprintf(stderr, "k8svet: failed writing output: %v\n", writeErr)
		return 2
	}

	if failEnabled {
		for _, f := range allFindings {
			if f.SeverityLvl >= threshold {
				return 1
			}
		}
	}
	return 0
}

func collectYAMLFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}

	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, path)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}
