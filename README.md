# karpentervet

Zero-dependency Go CLI security linter for Karpenter Kubernetes autoscaling manifests (`NodePool`, `EC2NodeClass`, `Provisioner`, `AWSNodeTemplate`).

## Features

- **14 domain-specific rules (`KP001`–`KP014`)** covering IMDSv1/hop-limit, EBS encryption & KMS, public node IPs, AMI pinning, `userData` secret leaks, unbounded `NodePool` limits, disruption budgets, and deprecated CRDs.
- **0–100 hardening score & grade** (`HARDENED`, `GOOD`, `WEAK`, `CRITICAL`) per file.
- **Multiple output formats**: human-readable table, indented JSON, and **SARIF 2.1.0** for GitHub Code Scanning.
- **Zero external dependencies**: pure Go 1.22+ standard library, fast single-binary CLI with stdin (`-`) and inline suppression support (`# karpentervet:ignore=KP001`).

## Install

```bash
go install github.com/zhaizhoux/karpentervet/cmd/karpentervet@latest
```

## Quick Start

```bash
karpentervet .
karpentervet --demo --fail-on none
karpentervet --format sarif --fail-on high ./k8s/karpenter > karpenter.sarif
cat nodeclass.yaml | karpentervet -
```

## Real `--demo` Output

```text
KARP  demo/karpenter.yaml — hardening score 0/100 [CRITICAL] (13 issue(s))

LOW      KP013  demo/karpenter.yaml:1  Uses legacy Karpenter API version
         fix: Migrate manifests to karpenter.sh/v1 (and karpenter.k8s.aws/v1).
LOW      KP014  demo/karpenter.yaml:2  Uses deprecated Provisioner or AWSNodeTemplate CRD
         fix: Migrate Provisioner to NodePool and AWSNodeTemplate to EC2NodeClass.
MEDIUM   KP009  demo/karpenter.yaml:12  NodePool sets expireAfter: Never
         fix: Set disruption.expireAfter to a bounded window such as 720h (30 days).
MEDIUM   KP008  demo/karpenter.yaml:14  Disruption budget allows 100% concurrent node eviction
         fix: Cap disruption budgets at 10% or a small fixed node count (e.g. '1').
HIGH     KP007  demo/karpenter.yaml:7  NodePool omits spec.limits (unbounded scale-out risk)
         fix: Define explicit spec.limits.cpu and spec.limits.memory bounds on every NodePool.
HIGH     KP003  demo/karpenter.yaml:21  associatePublicIPAddress is enabled on worker nodes
         fix: Place nodes in private subnets and set associatePublicIPAddress: false.
CRITICAL KP001  demo/karpenter.yaml:23  metadataOptions.httpTokens is set to optional (IMDSv1 enabled)
         fix: Set metadataOptions.httpTokens: required.
HIGH     KP004  demo/karpenter.yaml:24  httpPutResponseHopLimit is 2 (exceeds 1)
         fix: Set metadataOptions.httpPutResponseHopLimit: 1 and use IRSA or Pod Identity for pod credentials.
HIGH     KP005  demo/karpenter.yaml:26  EC2NodeClass AMI selector uses wildcard or @latest
         fix: Pin amiSelectorTerms to an explicit AMI ID or specific versioned alias.
MEDIUM   KP011  demo/karpenter.yaml:28  securityGroupSelectorTerms uses wildcard '*'
         fix: Match explicit security group IDs or tightly scoped discovery tags.
CRITICAL KP002  demo/karpenter.yaml:32  EBS block device mapping sets encrypted: false
         fix: Set ebs.encrypted: true and specify a KMS key ID.
MEDIUM   KP012  demo/karpenter.yaml:33  EBS volume sets deleteOnTermination: false
         fix: Set ebs.deleteOnTermination: true for ephemeral worker node disks.
MEDIUM   KP010  demo/karpenter.yaml:31  EBS blockDeviceMappings omits explicit kmsKeyID
         fix: Specify ebs.kmsKeyID pointing to a customer-managed KMS key.

Summary: 1 file(s) scanned, 13 issue(s) (critical=2 high=4 medium=5 low=2)
```

## License

MIT
