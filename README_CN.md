# karpentervet

零外部依赖的 Go CLI 安全审计工具，专为 **Karpenter** Kubernetes 自动扩缩容清单（`NodePool`、`EC2NodeClass`、`Provisioner`、`AWSNodeTemplate`）设计。

## 核心特性

- **14 条领域高信号规则（`KP001`–`KP014`）**：覆盖 IMDSv1/跳数限制、EBS 加密与 KMS、公网 IP、AMI 锁定、`userData` 密钥泄露、`NodePool` 上限与中断预算。
- **0–100 加固评分与 SARIF 2.1.0**：纯 Go 1.22+ 标准库，支持 Table/JSON/SARIF 输出及行内抑制（`# karpentervet:ignore=KP001`）。

## 安装与使用

```bash
go install github.com/zhaizhoux/karpentervet/cmd/karpentervet@latest
karpentervet --demo --fail-on none
karpentervet --format sarif --fail-on high ./k8s/karpenter > karpenter.sarif
```

## 许可

MIT License
