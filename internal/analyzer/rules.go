package analyzer

// Severity represents finding severity levels.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

func (s Severity) weight() int {
	switch s {
	case SeverityCritical:
		return 25
	case SeverityHigh:
		return 15
	case SeverityMedium:
		return 7
	case SeverityLow:
		return 3
	default:
		return 0
	}
}

func (s Severity) rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Karpenter hardening rule.
type Rule struct {
	ID          string
	Name        string
	Severity    Severity
	Category    string
	CWE         string
	Title       string
	Description string
	Fix         string
}

// Rules lists all 14 built-in karpentervet rules.
var Rules = []Rule{
	{
		ID:          "KP001",
		Name:        "IMDSv1Enabled",
		Severity:    SeverityCritical,
		Category:    "iam",
		CWE:         "CWE-269",
		Title:       "EC2NodeClass enables IMDSv1 (httpTokens: optional)",
		Description: "Allowing IMDSv1 lets SSRF vulnerabilities in pods retrieve EC2 instance IAM credentials without a session token.",
		Fix:         "Set metadataOptions.httpTokens: required.",
	},
	{
		ID:          "KP002",
		Name:        "UnencryptedRootVolume",
		Severity:    SeverityCritical,
		Category:    "encryption",
		CWE:         "CWE-311",
		Title:       "EBS block device mapping disables encryption",
		Description: "Setting encrypted: false on EBS volumes leaves node disks and ephemeral pod data unencrypted at rest.",
		Fix:         "Set ebs.encrypted: true and specify a KMS key ID.",
	},
	{
		ID:          "KP003",
		Name:        "PublicIPEnabledOnNodes",
		Severity:    SeverityHigh,
		Category:    "network",
		CWE:         "CWE-284",
		Title:       "EC2NodeClass assigns public IP addresses to worker nodes",
		Description: "Setting associatePublicIPAddress: true exposes worker nodes directly to the internet, expanding the attack surface.",
		Fix:         "Place nodes in private subnets and set associatePublicIPAddress: false.",
	},
	{
		ID:          "KP004",
		Name:        "OverbroadIMDSHopLimit",
		Severity:    SeverityHigh,
		Category:    "iam",
		CWE:         "CWE-250",
		Title:       "IMDS httpPutResponseHopLimit exceeds 1",
		Description: "A hop limit greater than 1 allows containerized workloads (non-hostNetwork pods) to access the EC2 node IAM role via IMDSv2.",
		Fix:         "Set metadataOptions.httpPutResponseHopLimit: 1 and use IRSA or Pod Identity for pod credentials.",
	},
	{
		ID:          "KP005",
		Name:        "UnpinnedAMIFamilyOrLatest",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-1104",
		Title:       "EC2NodeClass AMI selector uses wildcard '*' or '@latest'",
		Description: "Unpinned AMI selectors can roll out unvetted or breaking OS images across production nodes.",
		Fix:         "Pin amiSelectorTerms to an explicit AMI ID or specific versioned alias.",
	},
	{
		ID:          "KP006",
		Name:        "HardcodedSecretInUserData",
		Severity:    SeverityHigh,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Potential hardcoded secret or token in userData",
		Description: "Embedding tokens or passwords inside EC2NodeClass userData exposes them in Git and to anyone who can describe instances.",
		Fix:         "Fetch runtime secrets from AWS Secrets Manager / SSM Parameter Store via node IAM role.",
	},
	{
		ID:          "KP007",
		Name:        "MissingNodePoolLimits",
		Severity:    SeverityHigh,
		Category:    "cost-dos",
		CWE:         "CWE-770",
		Title:       "NodePool omits spec.limits",
		Description: "Without spec.limits (cpu/memory), a runaway autoscaling event or bug can provision unbounded cloud capacity.",
		Fix:         "Define explicit spec.limits.cpu and spec.limits.memory bounds on every NodePool.",
	},
	{
		ID:          "KP008",
		Name:        "AggressiveConsolidationBudget",
		Severity:    SeverityMedium,
		Category:    "availability",
		CWE:         "CWE-770",
		Title:       "Disruption budget allows 100% concurrent node eviction",
		Description: "Setting disruption.budgets nodes: '100%' allows Karpenter to disrupt every node in a pool simultaneously.",
		Fix:         "Cap disruption budgets at 10% or a small fixed node count (e.g. '1').",
	},
	{
		ID:          "KP009",
		Name:        "MissingExpireAfter",
		Severity:    SeverityMedium,
		Category:    "availability",
		CWE:         "CWE-770",
		Title:       "NodePool sets expireAfter: Never",
		Description: "Disabling node expiration prevents automatic rotation onto patched AMIs and kernel security fixes.",
		Fix:         "Set disruption.expireAfter to a bounded window such as 720h (30 days).",
	},
	{
		ID:          "KP010",
		Name:        "MissingKMSKeyForEBS",
		Severity:    SeverityMedium,
		Category:    "encryption",
		CWE:         "CWE-311",
		Title:       "EBS blockDeviceMappings omits explicit kmsKeyID",
		Description: "Using the default AWS-managed EBS key prevents customer-controlled key rotation and cross-account sharing policies.",
		Fix:         "Specify ebs.kmsKeyID pointing to a customer-managed KMS key.",
	},
	{
		ID:          "KP011",
		Name:        "WildcardSecurityGroupSelector",
		Severity:    SeverityMedium,
		Category:    "network",
		CWE:         "CWE-284",
		Title:       "securityGroupSelectorTerms uses wildcard '*'",
		Description: "Matching security groups with '*' may attach overly permissive ingress/egress rules to worker nodes.",
		Fix:         "Match explicit security group IDs or tightly scoped discovery tags.",
	},
	{
		ID:          "KP012",
		Name:        "DeleteOnTerminationFalse",
		Severity:    SeverityMedium,
		Category:    "hygiene",
		CWE:         "CWE-459",
		Title:       "EBS volume sets deleteOnTermination: false",
		Description: "Orphaned node root volumes persist after termination, retaining stale data and accumulating cloud costs.",
		Fix:         "Set ebs.deleteOnTermination: true for ephemeral worker node disks.",
	},
	{
		ID:          "KP013",
		Name:        "DeprecatedKarpenterAPIVersion",
		Severity:    SeverityLow,
		Category:    "hygiene",
		CWE:         "CWE-710",
		Title:       "Uses legacy karpenter.sh v1alpha5/v1beta1 API version",
		Description: "Older Karpenter API versions are deprecated in favor of karpenter.sh/v1.",
		Fix:         "Migrate manifests to karpenter.sh/v1 (and karpenter.k8s.aws/v1).",
	},
	{
		ID:          "KP014",
		Name:        "DeprecatedProvisionerCRD",
		Severity:    SeverityLow,
		Category:    "deprecation",
		CWE:         "CWE-1104",
		Title:       "Uses deprecated Provisioner or AWSNodeTemplate CRD",
		Description: "Provisioner and AWSNodeTemplate have been replaced by NodePool and EC2NodeClass.",
		Fix:         "Migrate Provisioner to NodePool and AWSNodeTemplate to EC2NodeClass.",
	},
}

var ruleIndex = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()
