package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/zhaizhoux/k8svet/internal/yaml"
)

// Severity represents finding criticality in ascending order.
type Severity int

const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	case SeverityLow:
		return "low"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a severity string into a Severity level.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow, true
	case "medium":
		return SeverityMedium, true
	case "high":
		return SeverityHigh, true
	case "critical":
		return SeverityCritical, true
	default:
		return 0, false
	}
}

// Rule describes a single lint check in the catalog.
type Rule struct {
	ID          string
	Severity    Severity
	Title       string
	Description string
	Remediation string
}

// Finding represents a single rule violation detected in a manifest.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    string   `json:"severity"`
	SeverityLvl Severity `json:"-"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Resource    string   `json:"resource"`
	Container   string   `json:"container,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// Catalog lists all built-in k8svet rules.
var Catalog = []Rule{
	{
		ID:          "KV001",
		Severity:    SeverityCritical,
		Title:       "Privileged container",
		Description: "Container runs with securityContext.privileged=true, granting near-root host access.",
		Remediation: "Remove privileged: true or set securityContext.privileged: false.",
	},
	{
		ID:          "KV002",
		Severity:    SeverityCritical,
		Title:       "Host namespace shared",
		Description: "Pod shares the host network, PID, or IPC namespace (hostNetwork/hostPID/hostIPC).",
		Remediation: "Remove hostNetwork, hostPID, and hostIPC unless strictly required by a node daemon.",
	},
	{
		ID:          "KV003",
		Severity:    SeverityCritical,
		Title:       "Sensitive hostPath volume mount",
		Description: "Pod mounts a host filesystem path via hostPath, risking host compromise or node coupling.",
		Remediation: "Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead of hostPath.",
	},
	{
		ID:          "KV004",
		Severity:    SeverityCritical,
		Title:       "Hardcoded secret in env value",
		Description: "Secret-like environment variable uses a plaintext literal value instead of secretKeyRef.",
		Remediation: "Move the secret into a Kubernetes Secret or external secret store and reference it with valueFrom.secretKeyRef.",
	},
	{
		ID:          "KV005",
		Severity:    SeverityCritical,
		Title:       "Overly broad RBAC permissions",
		Description: "Role/ClusterRole grants wildcard ('*') permissions or binding grants cluster-admin.",
		Remediation: "Restrict apiGroups, resources, and verbs to least-privilege values and avoid cluster-admin bindings.",
	},
	{
		ID:          "KV006",
		Severity:    SeverityHigh,
		Title:       "Container may run as root",
		Description: "Neither pod nor container sets runAsNonRoot: true, or runAsUser is explicitly 0.",
		Remediation: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.",
	},
	{
		ID:          "KV007",
		Severity:    SeverityHigh,
		Title:       "Privilege escalation allowed",
		Description: "Container does not explicitly set allowPrivilegeEscalation: false.",
		Remediation: "Set securityContext.allowPrivilegeEscalation: false on every container.",
	},
	{
		ID:          "KV008",
		Severity:    SeverityHigh,
		Title:       "Dangerous or undropped Linux capabilities",
		Description: "Container adds dangerous capabilities (e.g. SYS_ADMIN, NET_ADMIN, ALL) or does not drop ALL.",
		Remediation: "Set securityContext.capabilities.drop: [\"ALL\"] and add only minimal capabilities if required.",
	},
	{
		ID:          "KV009",
		Severity:    SeverityHigh,
		Title:       "Mutable container image tag",
		Description: "Container image uses :latest or omits a version tag/digest, risking unreviewed runtime drift.",
		Remediation: "Pin the image to an immutable tag (e.g. :1.2.3) or SHA-256 digest (@sha256:...).",
	},
	{
		ID:          "KV010",
		Severity:    SeverityMedium,
		Title:       "Writable root filesystem",
		Description: "Container does not set securityContext.readOnlyRootFilesystem: true.",
		Remediation: "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable scratch paths.",
	},
	{
		ID:          "KV011",
		Severity:    SeverityMedium,
		Title:       "Missing CPU or memory resource limits",
		Description: "Container omits resources.limits.cpu or resources.limits.memory.",
		Remediation: "Define both resources.limits.cpu and resources.limits.memory (plus requests).",
	},
	{
		ID:          "KV012",
		Severity:    SeverityMedium,
		Title:       "Missing liveness or readiness probe",
		Description: "Long-running workload container omits livenessProbe or readinessProbe.",
		Remediation: "Configure livenessProbe and readinessProbe for reliable rollouts and self-healing.",
	},
	{
		ID:          "KV013",
		Severity:    SeverityMedium,
		Title:       "Service account token auto-mounted",
		Description: "PodSpec does not set automountServiceAccountToken: false.",
		Remediation: "Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
	},
	{
		ID:          "KV014",
		Severity:    SeverityLow,
		Title:       "Workload targets default namespace",
		Description: "Namespaced workload uses the default namespace or omits metadata.namespace.",
		Remediation: "Specify an explicit non-default metadata.namespace for workload isolation.",
	},
}

var catalogByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Catalog))
	for _, r := range Catalog {
		m[r.ID] = r
	}
	return m
}()

// Options configures manifest auditing behavior.
type Options struct {
	IgnoreRules map[string]bool
}

// Audit parses a YAML manifest stream and returns all non-suppressed findings.
func Audit(filename, src string, opts Options) ([]Finding, int, error) {
	parsed, err := yaml.ParseStream(src)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", filename, err)
	}

	var findings []Finding
	emit := func(ruleID string, sevOverride Severity, line int, resource, container, msg string) {
		if isSuppressed(ruleID, line, parsed, opts.IgnoreRules) {
			return
		}
		rule := catalogByID[ruleID]
		sev := rule.Severity
		if sevOverride != 0 {
			sev = sevOverride
		}
		findings = append(findings, Finding{
			RuleID:      ruleID,
			Severity:    sev.String(),
			SeverityLvl: sev,
			File:        filename,
			Line:        line,
			Resource:    resource,
			Container:   container,
			Message:     msg,
			Remediation: rule.Remediation,
		})
	}

	k8sDocs := 0
	for _, doc := range parsed.Documents {
		root := doc.Root
		if root == nil || root.Kind != yaml.KindMapping {
			continue
		}
		kind := root.Get("kind").String()
		apiVersion := root.Get("apiVersion").String()
		if kind == "" || apiVersion == "" {
			continue
		}
		k8sDocs++

		meta := root.Get("metadata")
		name := meta.Get("name").String()
		if name == "" {
			name = "<unnamed>"
		}
		resource := kind + "/" + name

		// Handle List / v1 List wrapper documents cleanly.
		if kind == "List" {
			if items := root.Get("items"); items != nil && items.Kind == yaml.KindSequence {
				for _, item := range items.Seq {
					auditResource(item, emit)
				}
			}
			continue
		}

		auditResource(root, emit)
		_ = resource
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].SeverityLvl != findings[j].SeverityLvl {
			return findings[i].SeverityLvl > findings[j].SeverityLvl
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return findings, k8sDocs, nil
}

type emitter func(ruleID string, sevOverride Severity, line int, resource, container, msg string)

func auditResource(root *yaml.Node, emit emitter) {
	if root == nil || root.Kind != yaml.KindMapping {
		return
	}
	kind := root.Get("kind").String()
	meta := root.Get("metadata")
	name := meta.Get("name").String()
	if name == "" {
		name = "<unnamed>"
	}
	resource := kind + "/" + name

	// RBAC checks
	switch kind {
	case "Role", "ClusterRole":
		auditRBACRole(root, resource, emit)
	case "RoleBinding", "ClusterRoleBinding":
		auditRBACBinding(root, resource, emit)
	}

	// KV014: default namespace on namespaced workload/RBAC resources
	if isNamespacedCheckedKind(kind) {
		nsNode := meta.Get("namespace")
		ns := strings.TrimSpace(nsNode.String())
		if ns == "" || ns == "default" {
			line := root.Line
			if nsNode != nil && nsNode.Line > 0 {
				line = nsNode.Line
			} else if meta != nil && meta.Line > 0 {
				line = meta.Line
			}
			if ns == "default" {
				emit("KV014", 0, line, resource, "", "resource explicitly targets the 'default' namespace")
			} else {
				emit("KV014", 0, line, resource, "", "metadata.namespace is omitted (defaults to 'default')")
			}
		}
	}

	// Locate PodSpec for workload kinds
	podSpec, longRunning := extractPodSpec(kind, root)
	if podSpec == nil {
		return
	}

	auditPodSpec(podSpec, resource, longRunning, emit)
}

func isNamespacedCheckedKind(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController", "Role", "RoleBinding":
		return true
	}
	return false
}

func extractPodSpec(kind string, root *yaml.Node) (*yaml.Node, bool) {
	switch kind {
	case "Pod":
		return root.Get("spec"), false
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController":
		return root.GetPath("spec", "template", "spec"), true
	case "Job":
		return root.GetPath("spec", "template", "spec"), false
	case "CronJob":
		return root.GetPath("spec", "jobTemplate", "spec", "template", "spec"), false
	default:
		return nil, false
	}
}

func auditPodSpec(podSpec *yaml.Node, resource string, longRunning bool, emit emitter) {
	// KV002: hostNetwork / hostPID / hostIPC
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if node := podSpec.Get(field); node != nil {
			if b, ok := node.Bool(); ok && b {
				emit("KV002", 0, node.Line, resource, "", fmt.Sprintf("pod enables %s: true", field))
			}
		}
	}

	// KV003: hostPath volumes
	if vols := podSpec.Get("volumes"); vols != nil && vols.Kind == yaml.KindSequence {
		for _, vol := range vols.Seq {
			hp := vol.Get("hostPath")
			if hp == nil || hp.Kind != yaml.KindMapping {
				continue
			}
			pathNode := hp.Get("path")
			p := strings.TrimSpace(pathNode.String())
			line := hp.Line
			if pathNode != nil && pathNode.Line > 0 {
				line = pathNode.Line
			}
			if isSensitiveHostPath(p) {
				emit("KV003", SeverityCritical, line, resource, "", fmt.Sprintf("mounts sensitive hostPath %q", p))
			} else {
				emit("KV003", SeverityHigh, line, resource, "", fmt.Sprintf("mounts hostPath %q", p))
			}
		}
	}

	// KV013: automountServiceAccountToken
	autoMount := podSpec.Get("automountServiceAccountToken")
	if autoMount == nil {
		emit("KV013", 0, podSpec.Line, resource, "", "automountServiceAccountToken is not explicitly set to false")
	} else if b, ok := autoMount.Bool(); ok && b {
		emit("KV013", 0, autoMount.Line, resource, "", "automountServiceAccountToken is set to true")
	}

	podSC := podSpec.Get("securityContext")
	podRunAsNonRoot := false
	if podSC != nil {
		if b, ok := podSC.Get("runAsNonRoot").Bool(); ok && b {
			podRunAsNonRoot = true
		}
	}

	// Check containers, initContainers, and ephemeralContainers
	for _, group := range []struct {
		key           string
		requireProbes bool
	}{
		{key: "containers", requireProbes: longRunning},
		{key: "initContainers", requireProbes: false},
		{key: "ephemeralContainers", requireProbes: false},
	} {
		list := podSpec.Get(group.key)
		if list == nil || list.Kind != yaml.KindSequence {
			continue
		}
		for _, c := range list.Seq {
			if c == nil || c.Kind != yaml.KindMapping {
				continue
			}
			auditContainer(c, resource, podRunAsNonRoot, group.requireProbes, emit)
		}
	}
}

func auditContainer(c *yaml.Node, resource string, podRunAsNonRoot bool, requireProbes bool, emit emitter) {
	cname := c.Get("name").String()
	if cname == "" {
		cname = "<unnamed>"
	}
	sc := c.Get("securityContext")

	// KV001: privileged
	if sc != nil {
		if priv := sc.Get("privileged"); priv != nil {
			if b, ok := priv.Bool(); ok && b {
				emit("KV001", 0, priv.Line, resource, cname, "container runs with securityContext.privileged: true")
			}
		}
	}

	// KV004: hardcoded secret in env[].value
	if envs := c.Get("env"); envs != nil && envs.Kind == yaml.KindSequence {
		for _, e := range envs.Seq {
			if e == nil || e.Kind != yaml.KindMapping {
				continue
			}
			envName := e.Get("name").String()
			valNode := e.Get("value")
			if valNode == nil || valNode.Kind != yaml.KindScalar || strings.TrimSpace(valNode.Value) == "" {
				continue
			}
			if looksLikeSecretEnv(envName) && !isPlaceholderEnvValue(valNode.Value) {
				emit("KV004", 0, valNode.Line, resource, cname, fmt.Sprintf("env var %q sets a hardcoded secret value", envName))
			}
		}
	}

	// KV006: runAsNonRoot / runAsUser == 0
	runAsRootReported := false
	if sc != nil {
		if uidNode := sc.Get("runAsUser"); uidNode != nil && uidNode.Kind == yaml.KindScalar {
			if uid, err := strconv.Atoi(strings.TrimSpace(uidNode.Value)); err == nil && uid == 0 {
				emit("KV006", 0, uidNode.Line, resource, cname, "container explicitly sets runAsUser: 0 (root)")
				runAsRootReported = true
			}
		}
		if !runAsRootReported {
			if nr := sc.Get("runAsNonRoot"); nr != nil {
				if b, ok := nr.Bool(); ok && !b {
					emit("KV006", 0, nr.Line, resource, cname, "container sets runAsNonRoot: false")
					runAsRootReported = true
				} else if ok && b {
					runAsRootReported = true // satisfied
				}
			}
		}
	}
	if !runAsRootReported && !podRunAsNonRoot {
		line := c.Line
		if sc != nil && sc.Line > 0 {
			line = sc.Line
		}
		emit("KV006", 0, line, resource, cname, "runAsNonRoot: true is not set on container or pod securityContext")
	}

	// KV007: allowPrivilegeEscalation
	if sc == nil {
		emit("KV007", 0, c.Line, resource, cname, "securityContext.allowPrivilegeEscalation is not set to false")
	} else if ape := sc.Get("allowPrivilegeEscalation"); ape == nil {
		emit("KV007", 0, sc.Line, resource, cname, "securityContext.allowPrivilegeEscalation is not set to false")
	} else if b, ok := ape.Bool(); ok && b {
		emit("KV007", 0, ape.Line, resource, cname, "securityContext.allowPrivilegeEscalation is explicitly true")
	}

	// KV008: Linux capabilities
	auditCapabilities(c, sc, resource, cname, emit)

	// KV009: mutable image tag
	if img := c.Get("image"); img != nil && img.Kind == yaml.KindScalar {
		if reason := checkMutableImage(img.Value); reason != "" {
			emit("KV009", 0, img.Line, resource, cname, fmt.Sprintf("image %q %s", img.Value, reason))
		}
	}

	// KV010: readOnlyRootFilesystem
	if sc == nil {
		emit("KV010", 0, c.Line, resource, cname, "securityContext.readOnlyRootFilesystem is not set to true")
	} else if ro := sc.Get("readOnlyRootFilesystem"); ro == nil {
		emit("KV010", 0, sc.Line, resource, cname, "securityContext.readOnlyRootFilesystem is not set to true")
	} else if b, ok := ro.Bool(); ok && !b {
		emit("KV010", 0, ro.Line, resource, cname, "securityContext.readOnlyRootFilesystem is set to false")
	}

	// KV011: resources.limits.cpu and resources.limits.memory
	resNode := c.Get("resources")
	limits := resNode.Get("limits")
	hasCPU := limits.Get("cpu") != nil && strings.TrimSpace(limits.Get("cpu").String()) != ""
	hasMem := limits.Get("memory") != nil && strings.TrimSpace(limits.Get("memory").String()) != ""
	if !hasCPU || !hasMem {
		line := c.Line
		if limits != nil && limits.Line > 0 {
			line = limits.Line
		} else if resNode != nil && resNode.Line > 0 {
			line = resNode.Line
		}
		switch {
		case !hasCPU && !hasMem:
			emit("KV011", 0, line, resource, cname, "container omits both resources.limits.cpu and resources.limits.memory")
		case !hasCPU:
			emit("KV011", 0, line, resource, cname, "container omits resources.limits.cpu")
		default:
			emit("KV011", 0, line, resource, cname, "container omits resources.limits.memory")
		}
	}

	// KV012: livenessProbe & readinessProbe on long-running containers
	if requireProbes {
		hasLive := c.Get("livenessProbe") != nil
		hasReady := c.Get("readinessProbe") != nil
		if !hasLive && !hasReady {
			emit("KV012", 0, c.Line, resource, cname, "container defines neither livenessProbe nor readinessProbe")
		} else if !hasLive {
			emit("KV012", 0, c.Line, resource, cname, "container omits livenessProbe")
		} else if !hasReady {
			emit("KV012", 0, c.Line, resource, cname, "container omits readinessProbe")
		}
	}
}

var dangerousCaps = map[string]bool{
	"ALL":             true,
	"SYS_ADMIN":       true,
	"NET_ADMIN":       true,
	"SYS_PTRACE":      true,
	"SYS_MODULE":      true,
	"DAC_OVERRIDE":    true,
	"DAC_READ_SEARCH": true,
	"NET_RAW":         true,
	"SYS_RAWIO":       true,
	"BPF":             true,
	"PERFMON":         true,
}

func auditCapabilities(c, sc *yaml.Node, resource, cname string, emit emitter) {
	if sc == nil {
		emit("KV008", 0, c.Line, resource, cname, "container does not drop ALL Linux capabilities")
		return
	}
	caps := sc.Get("capabilities")
	if caps == nil || caps.Kind != yaml.KindMapping {
		emit("KV008", 0, sc.Line, resource, cname, "container does not drop ALL Linux capabilities")
		return
	}

	droppedAll := false
	if drop := caps.Get("drop"); drop != nil && drop.Kind == yaml.KindSequence {
		for _, item := range drop.Seq {
			if strings.EqualFold(strings.TrimSpace(item.String()), "ALL") {
				droppedAll = true
				break
			}
		}
	}
	if !droppedAll {
		emit("KV008", 0, caps.Line, resource, cname, "securityContext.capabilities.drop does not include ALL")
	}

	if add := caps.Get("add"); add != nil && add.Kind == yaml.KindSequence {
		for _, item := range add.Seq {
			capName := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(item.String()), "CAP_"))
			if dangerousCaps[capName] {
				emit("KV008", 0, item.Line, resource, cname, fmt.Sprintf("container adds dangerous Linux capability %q", item.String()))
			}
		}
	}
}

func auditRBACRole(root *yaml.Node, resource string, emit emitter) {
	rulesNode := root.Get("rules")
	if rulesNode == nil || rulesNode.Kind != yaml.KindSequence {
		return
	}
	for _, r := range rulesNode.Seq {
		if r == nil || r.Kind != yaml.KindMapping {
			continue
		}
		for _, field := range []string{"verbs", "resources", "apiGroups"} {
			seq := r.Get(field)
			if seq == nil || seq.Kind != yaml.KindSequence {
				continue
			}
			for _, item := range seq.Seq {
				if strings.TrimSpace(item.String()) == "*" {
					emit("KV005", 0, item.Line, resource, "", fmt.Sprintf("RBAC rule grants wildcard '*' in %s", field))
				}
			}
		}
	}
}

func auditRBACBinding(root *yaml.Node, resource string, emit emitter) {
	roleRef := root.Get("roleRef")
	if roleRef == nil || roleRef.Kind != yaml.KindMapping {
		return
	}
	nameNode := roleRef.Get("name")
	if strings.TrimSpace(nameNode.String()) == "cluster-admin" {
		emit("KV005", 0, nameNode.Line, resource, "", "RBAC binding grants the 'cluster-admin' role")
	}
}

func isSensitiveHostPath(p string) bool {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	if p == "" {
		return true // root "/"
	}
	sensitive := []string{
		"/etc", "/var/run", "/run", "/proc", "/sys", "/dev", "/root", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd",
	}
	for _, prefix := range sensitive {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

func looksLikeSecretEnv(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	// Exclude obvious non-secret metadata/path names.
	for _, suffix := range []string{"_FILE", "_PATH", "_DIR", "_URL", "_HOST", "_PORT", "_ENABLED", "_TIMEOUT", "_NAME", "_HEADER"} {
		if strings.HasSuffix(upper, suffix) {
			return false
		}
	}
	for _, kw := range []string{"PASSWORD", "PASSWD", "SECRET", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_TOKEN", "BEARER_TOKEN", "JWT_SECRET", "CLIENT_SECRET", "TOKEN"} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

func isPlaceholderEnvValue(v string) bool {
	s := strings.TrimSpace(v)
	// Template expressions like $(VAR), ${VAR}, or {{ .Values... }} are not hardcoded literals.
	return strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "${") || strings.HasPrefix(s, "{{")
}

func checkMutableImage(image string) string {
	img := strings.TrimSpace(image)
	if img == "" {
		return ""
	}
	// Digest-pinned images are immutable.
	if strings.Contains(img, "@sha256:") {
		return ""
	}
	// Strip registry host (which may contain a port like localhost:5000/app).
	lastSlash := strings.LastIndex(img, "/")
	afterSlash := img[lastSlash+1:]
	colonIdx := strings.LastIndex(afterSlash, ":")
	if colonIdx < 0 {
		return "omits an explicit tag (implicitly uses :latest)"
	}
	tag := afterSlash[colonIdx+1:]
	if strings.EqualFold(tag, "latest") {
		return "uses mutable ':latest' tag"
	}
	return ""
}

func isSuppressed(ruleID string, line int, parsed *yaml.ParseResult, globalIgnore map[string]bool) bool {
	id := strings.ToUpper(ruleID)
	if globalIgnore[id] || globalIgnore["*"] {
		return true
	}
	if parsed.FileIgnores[id] || parsed.FileIgnores["*"] {
		return true
	}
	// Match inline ignore on the exact line OR the immediately preceding comment line.
	for _, l := range []int{line, line - 1} {
		if m := parsed.LineIgnores[l]; m != nil && (m[id] || m["*"]) {
			return true
		}
	}
	return false
}
