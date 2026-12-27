package analyzer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls analyzer filtering behavior.
type Options struct {
	Ignore map[string]bool
}

// Finding represents a single rule violation.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore records the 0-100 hardening score for a scanned file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Findings int    `json:"findings"`
}

// Summary aggregates finding counts by severity.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Result holds all findings and scores from a scan.
type Result struct {
	FilesScanned int
	Findings     []Finding
	Scores       []FileScore
}

// Summarize computes aggregate counts.
func (r Result) Summarize() Summary {
	var s Summary
	s.Total = len(r.Findings)
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	return s
}

// ShouldFail returns true if any finding meets or exceeds minSeverity.
func (r Result) ShouldFail(minSeverity Severity) bool {
	threshold := minSeverity.rank()
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if f.Severity.rank() >= threshold {
			return true
		}
	}
	return false
}

var (
	reIgnoreComment = regexp.MustCompile(`(?i)#\s*karpentervet:ignore=([a-z0-9_,]+)`)
	reKarpMarker    = regexp.MustCompile(`(?i)(karpenter\.sh/|karpenter\.k8s\.aws/|ec2nodeclass|awsnodetemplate|nodepool)`)
	reIMDSv1        = regexp.MustCompile(`(?i)httptokens\s*:\s*["']?optional["']?`)
	reUnencEBS      = regexp.MustCompile(`(?i)encrypted\s*:\s*["']?false["']?`)
	rePubIP         = regexp.MustCompile(`(?i)associatepublicipaddress\s*:\s*["']?true["']?`)
	reHopLimit      = regexp.MustCompile(`(?i)httpputresponsehoplimit\s*:\s*["']?(\d+)["']?`)
	reLatestAMI     = regexp.MustCompile(`(?i)(alias\s*:\s*["']?[^"'\s]*@latest["']?|name\s*:\s*["']?\*["']?)`)
	reUserDataSec   = regexp.MustCompile(`(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["']?[a-z0-9/_+=.-]{8,}["']?`)
	reBudget100     = regexp.MustCompile(`(?i)nodes\s*:\s*["']?100%["']?`)
	reExpireNever   = regexp.MustCompile(`(?i)expireafter\s*:\s*["']?never["']?`)
	reDelTermFalse  = regexp.MustCompile(`(?i)deleteontermination\s*:\s*["']?false["']?`)
	reLegacyAPI     = regexp.MustCompile(`(?i)^\s*apiversion\s*:\s*["']?karpenter\.(sh|k8s\.aws)/(v1alpha5|v1beta1)["']?\s*$`)
	reLegacyKind    = regexp.MustCompile(`(?i)^\s*kind\s*:\s*["']?(provisioner|awsnodetemplate)["']?\s*$`)
)

func isKarpenterFile(path, content string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yaml" && ext != ".yml" {
		return false
	}
	return reKarpMarker.MatchString(content)
}

// AnalyzePaths scans all given files or directories for Karpenter YAML manifests.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, fmt.Errorf("stat %s: %w", p, err)
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if (ext == ".yaml" || ext == ".yml") && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)
	var out Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, fmt.Errorf("read %s: %w", f, err)
		}
		content := string(data)
		if !isKarpenterFile(f, content) {
			continue
		}
		res, err := AnalyzeContent(f, content, opts)
		if err != nil {
			return Result{}, err
		}
		out.FilesScanned += res.FilesScanned
		out.Findings = append(out.Findings, res.Findings...)
		out.Scores = append(out.Scores, res.Scores...)
	}
	return out, nil
}

type kdoc struct {
	kind         string
	startLine    int
	hasLimits    bool
	hasEBS       bool
	ebsLine      int
	hasKMS       bool
	inSGSelector bool
	inAMI        bool
	inUserData   bool
}

// AnalyzeContent scans a single Karpenter YAML document string.
func AnalyzeContent(file, content string, opts Options) (Result, error) {
	lines := strings.Split(content, "\n")
	var findings []Finding

	globalIgnore := make(map[string]bool)
	for id, v := range opts.Ignore {
		if v {
			globalIgnore[strings.ToUpper(id)] = true
		}
	}

	lineIgnored := func(idx int, ruleID string) bool {
		if globalIgnore["ALL"] || globalIgnore[ruleID] {
			return true
		}
		check := func(line string) bool {
			m := reIgnoreComment.FindStringSubmatch(line)
			if len(m) < 2 {
				return false
			}
			for _, part := range strings.Split(m[1], ",") {
				id := strings.ToUpper(strings.TrimSpace(part))
				if id == "ALL" || id == ruleID {
					return true
				}
			}
			return false
		}
		if idx < 0 || idx >= len(lines) {
			return false
		}
		if check(lines[idx]) {
			return true
		}
		if idx > 0 && check(lines[idx-1]) {
			return true
		}
		return false
	}

	add := func(ruleID string, lineIdx int, msg string) {
		if lineIdx < 0 {
			lineIdx = 0
		}
		if lineIgnored(lineIdx, ruleID) {
			return
		}
		r := ruleIndex[ruleID]
		findings = append(findings, Finding{
			RuleID:   r.ID,
			RuleName: r.Name,
			Severity: r.Severity,
			Category: r.Category,
			CWE:      r.CWE,
			File:     file,
			Line:     lineIdx + 1,
			Message:  msg,
			Fix:      r.Fix,
		})
	}

	flush := func(d *kdoc) {
		if d.kind == "nodepool" && !d.hasLimits {
			add("KP007", d.startLine, "NodePool omits spec.limits (unbounded scale-out risk)")
		}
		if d.hasEBS && !d.hasKMS {
			add("KP010", d.ebsLine, "EBS blockDeviceMappings omits explicit kmsKeyID")
		}
	}

	d := &kdoc{}
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			flush(d)
			d = &kdoc{startLine: i + 1}
			continue
		}
		low := strings.ToLower(trimmed)

		if strings.HasPrefix(low, "kind:") {
			d.kind = strings.Trim(strings.TrimSpace(low[len("kind:"):]), `"'`)
			d.startLine = i
		}
		if strings.HasPrefix(low, "limits:") {
			d.hasLimits = true
		}
		if strings.HasPrefix(low, "ebs:") {
			d.hasEBS = true
			d.ebsLine = i
		}
		if strings.HasPrefix(low, "kmskeyid:") {
			d.hasKMS = true
		}

		if strings.HasPrefix(low, "securitygroupselectorterms:") {
			d.inSGSelector = true
			d.inAMI = false
			d.inUserData = false
			continue
		}
		if strings.HasPrefix(low, "amiselectorterms:") {
			d.inAMI = true
			d.inSGSelector = false
			d.inUserData = false
			continue
		}
		if strings.HasPrefix(low, "userdata:") {
			d.inUserData = true
			d.inAMI = false
			d.inSGSelector = false
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			d.inSGSelector = false
			d.inAMI = false
			d.inUserData = false
		}

		if d.inSGSelector && strings.Contains(trimmed, "*") {
			add("KP011", i, "securityGroupSelectorTerms uses wildcard '*'")
		}
		if d.inAMI && reLatestAMI.MatchString(trimmed) {
			add("KP005", i, "EC2NodeClass AMI selector uses wildcard or @latest")
		}
		if d.inUserData && reUserDataSec.MatchString(trimmed) {
			add("KP006", i, "Potential hardcoded secret detected in EC2NodeClass userData")
		}

		if reIMDSv1.MatchString(trimmed) {
			add("KP001", i, "metadataOptions.httpTokens is set to optional (IMDSv1 enabled)")
		}
		if reUnencEBS.MatchString(trimmed) {
			add("KP002", i, "EBS block device mapping sets encrypted: false")
		}
		if rePubIP.MatchString(trimmed) {
			add("KP003", i, "associatePublicIPAddress is enabled on worker nodes")
		}
		if m := reHopLimit.FindStringSubmatch(trimmed); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 1 {
				add("KP004", i, fmt.Sprintf("httpPutResponseHopLimit is %d (exceeds 1)", n))
			}
		}
		if reBudget100.MatchString(trimmed) {
			add("KP008", i, "Disruption budget allows 100% concurrent node eviction")
		}
		if reExpireNever.MatchString(trimmed) {
			add("KP009", i, "NodePool sets expireAfter: Never")
		}
		if reDelTermFalse.MatchString(trimmed) {
			add("KP012", i, "EBS volume sets deleteOnTermination: false")
		}
		if reLegacyAPI.MatchString(trimmed) {
			add("KP013", i, "Uses legacy Karpenter API version")
		}
		if reLegacyKind.MatchString(trimmed) {
			add("KP014", i, "Uses deprecated Provisioner or AWSNodeTemplate CRD")
		}
	}
	flush(d)

	score := 100
	for _, f := range findings {
		score -= f.Severity.weight()
	}
	if score < 0 {
		score = 0
	}

	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores: []FileScore{
			{
				File:     file,
				Score:    score,
				Grade:    gradeFor(score),
				Findings: len(findings),
			},
		},
	}, nil
}

func gradeFor(score int) string {
	switch {
	case score >= 90:
		return "HARDENED"
	case score >= 75:
		return "GOOD"
	case score >= 50:
		return "WEAK"
	default:
		return "CRITICAL"
	}
}
