# k8svet

**Zero-dependency Kubernetes manifest security & reliability linter — single Go binary, sub-5ms checks, SARIF 2.1.0 & Helm stdin ready.**

[English](README.md) | [中文说明](README_CN.md)

## Features

- **Zero external dependencies**: Pure Go 1.22+ standard library with a built-in multi-document YAML parser (`---` streams, flow maps/lists, block scalars, line tracking).
- **14 high-signal rules (`KV001`–`KV014`)**: Catches privileged containers, host namespaces, sensitive `hostPath` mounts, hardcoded env secrets, RBAC wildcards/`cluster-admin`, root execution, missing capability drops, `:latest`/untagged images, writable root FS, missing resource limits, missing probes, SA token auto-mount, and `default` namespace usage.
- **Helm & Kustomize pipeline ready**: Read rendered multi-document YAML directly from stdin (`helm template . | k8svet -`) or recursively scan directories.
- **CI-native outputs & gates**: Table, JSON, and GitHub Code Scanning **SARIF 2.1.0** output with configurable `--fail-on` severity thresholds.
- **Surgical suppressions**: Ignore specific rules inline (`# k8svet:ignore=KV009`), per file (`# k8svet:ignore-file=KV014`), or via CLI (`--ignore`).

## Quick Start

Install in one command (Go 1.22+):

```bash
go install github.com/zhaizhoux/k8svet@latest
```

Try it immediately with zero files using `--demo`:

```bash
k8svet --demo
```

Scan a directory, manifest file, or Helm output:

```bash
k8svet ./k8s/
k8svet --format sarif --fail-on high ./deploy/ > k8svet.sarif
helm template my-release ./chart | k8svet -
```

## Example Output

Real output from `k8svet --demo`:

```text
demo/checkout-api.yaml:4  LOW       KV014  [Deployment/checkout-api] metadata.namespace is omitted (defaults to 'default')
    fix: Specify an explicit non-default metadata.namespace for workload isolation.
demo/checkout-api.yaml:8  CRITICAL  KV002  [Deployment/checkout-api] pod enables hostNetwork: true
    fix: Remove hostNetwork, hostPID, and hostIPC unless strictly required by a node daemon.
demo/checkout-api.yaml:12  CRITICAL  KV003  [Deployment/checkout-api] mounts sensitive hostPath "/var/run/docker.sock"
    fix: Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead of hostPath.
demo/checkout-api.yaml:15  HIGH      KV009  [Deployment/checkout-api (api)] image "ghcr.io/acme/checkout:latest" uses mutable ':latest' tag
    fix: Pin the image to an immutable tag (e.g. :1.2.3) or SHA-256 digest (@sha256:...).
demo/checkout-api.yaml:18  CRITICAL  KV004  [Deployment/checkout-api (api)] env var "STRIPE_API_KEY" sets a hardcoded secret value
    fix: Move the secret into a Kubernetes Secret or external secret store and reference it with valueFrom.secretKeyRef.
demo/checkout-api.yaml:20  CRITICAL  KV001  [Deployment/checkout-api (api)] container runs with securityContext.privileged: true
    fix: Remove privileged: true or set securityContext.privileged: false.
demo/checkout-api.yaml:28  CRITICAL  KV005  [ClusterRoleBinding/checkout-ops] RBAC binding grants the 'cluster-admin' role
    fix: Restrict apiGroups, resources, and verbs to least-privilege values and avoid cluster-admin bindings.

Summary: 14 finding(s) across 1 file(s), 2 resource(s) (critical=5, high=4, medium=4, low=1)
```

## Built-in Rules

Run `k8svet --list-rules` to view all rules:

| Rule | Severity | Check |
| --- | --- | --- |
| `KV001` | CRITICAL | Privileged container (`securityContext.privileged: true`) |
| `KV002` | CRITICAL | Host namespace shared (`hostNetwork`, `hostPID`, `hostIPC`) |
| `KV003` | CRITICAL / HIGH | `hostPath` volume mount (critical for sensitive host paths like `/var/run/docker.sock`, `/etc`, `/`) |
| `KV004` | CRITICAL | Hardcoded secret literal in `env[].value` |
| `KV005` | CRITICAL | RBAC wildcard `*` permissions or `cluster-admin` binding |
| `KV006` | HIGH | Container may run as root (`runAsNonRoot` missing/false or `runAsUser: 0`) |
| `KV007` | HIGH | `allowPrivilegeEscalation` not set to `false` |
| `KV008` | HIGH | Dangerous Linux capabilities added or `drop: ["ALL"]` missing |
| `KV009` | HIGH | Mutable image tag (`:latest` or untagged without `@sha256:`) |
| `KV010` | MEDIUM | `readOnlyRootFilesystem` not set to `true` |
| `KV011` | MEDIUM | Missing `resources.limits.cpu` or `resources.limits.memory` |
| `KV012` | MEDIUM | Missing `livenessProbe` or `readinessProbe` on long-running workloads |
| `KV013` | MEDIUM | `automountServiceAccountToken` not set to `false` |
| `KV014` | LOW | Resource targets `default` namespace or omits `metadata.namespace` |

## Why `k8svet`?

| Tool | Runtime / Deps | Binary Size | Helm stdin (`-`) | SARIF 2.1.0 | Inline Ignore |
| --- | --- | --- | --- | --- | --- |
| **`k8svet`** | **Go stdlib only (0 deps)** | **~2 MB** | **Yes** | **Yes** | **Yes** |
| `kube-linter` | Go + client-go + heavy graph | ~60 MB | Yes | Yes | Annotations |
| `checkov` | Python runtime + pip packages | 100+ MB | Limited | Yes | Yes |

## Inline Suppressions

```yaml
# k8svet:ignore-file=KV014
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/worker:latest # k8svet:ignore=KV009
```

## License

MIT
