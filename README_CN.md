# k8svet

**零依赖 Kubernetes Manifest 安全与可靠性静态审计 CLI —— 纯 Go 标准库单文件、毫秒级扫描、原生支持 SARIF 2.1.0 与 Helm 管道输入。**

[English](README.md) | [中文说明](README_CN.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 标准库实现，内置多文档 YAML 解析器（支持 `---` 多文档、流式列表/映射、块标量与精确行号追踪）。
- **14 条高信噪比规则（`KV001`–`KV014`）**：覆盖特权容器、宿主机命名空间共享、敏感 `hostPath` 挂载、明文环境变量密钥、RBAC 通配符 / `cluster-admin` 绑定、Root 运行、提权防护、Linux Capabilities、`:latest` 可变镜像标签、只读根文件系统、资源 Limits、探针、ServiceAccount Token 自动挂载与 `default` 命名空间。
- **开箱即用 Helm / Kustomize 集成**：支持从标准输入读取渲染结果（`helm template . | k8svet -`）以及递归扫描目录。
- **CI 友好输出与门禁**：内置 Table、JSON 与 GitHub Code Scanning **SARIF 2.1.0** 格式，支持 `--fail-on` 级别阈值控制退出码。
- **精细化忽略机制**：支持行级注释（`# k8svet:ignore=KV009`）、文件级注释（`# k8svet:ignore-file=KV014`）及命令行 `--ignore`。

## 快速上手

一条命令安装（需 Go 1.22+）：

```bash
go install github.com/zhaizhoux/k8svet@latest
```

无需准备配置文件，直接运行内置示例体验：

```bash
k8svet --demo
```

扫描目录、单文件或管道输出：

```bash
k8svet ./k8s/
k8svet --format sarif --fail-on high ./deploy/ > k8svet.sarif
helm template my-release ./chart | k8svet -
```

## 真实运行输出

```text
demo/checkout-api.yaml:8  CRITICAL  KV002  [Deployment/checkout-api] pod enables hostNetwork: true
    fix: Remove hostNetwork, hostPID, and hostIPC unless strictly required by a node daemon.
demo/checkout-api.yaml:12  CRITICAL  KV003  [Deployment/checkout-api] mounts sensitive hostPath "/var/run/docker.sock"
    fix: Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead of hostPath.
demo/checkout-api.yaml:18  CRITICAL  KV004  [Deployment/checkout-api (api)] env var "STRIPE_API_KEY" sets a hardcoded secret value
    fix: Move the secret into a Kubernetes Secret or external secret store and reference it with valueFrom.secretKeyRef.
demo/checkout-api.yaml:20  CRITICAL  KV001  [Deployment/checkout-api (api)] container runs with securityContext.privileged: true
    fix: Remove privileged: true or set securityContext.privileged: false.
demo/checkout-api.yaml:28  CRITICAL  KV005  [ClusterRoleBinding/checkout-ops] RBAC binding grants the 'cluster-admin' role
    fix: Restrict apiGroups, resources, and verbs to least-privilege values and avoid cluster-admin bindings.

Summary: 14 finding(s) across 1 file(s), 2 resource(s) (critical=5, high=4, medium=4, low=1)
```

## 开源协议

MIT
