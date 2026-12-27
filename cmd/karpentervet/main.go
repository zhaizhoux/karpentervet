package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/karpentervet/internal/analyzer"
	"github.com/zhaizhoux/karpentervet/internal/report"
)

var version = "0.1.0"

const demoKarpenter = `apiVersion: karpenter.sh/v1beta1
kind: Provisioner
metadata:
  name: legacy
---
apiVersion: karpenter.sh/v1
kind: NodePool
metadata:
  name: default
spec:
  disruption:
    expireAfter: Never
    budgets:
      - nodes: "100%"
---
apiVersion: karpenter.k8s.aws/v1
kind: EC2NodeClass
metadata:
  name: default
spec:
  associatePublicIPAddress: true
  metadataOptions:
    httpTokens: optional
    httpPutResponseHopLimit: 2
  amiSelectorTerms:
    - alias: al2023@latest
  securityGroupSelectorTerms:
    - name: "*"
  blockDeviceMappings:
    - deviceName: /dev/xvda
      ebs:
        encrypted: false
        deleteOnTermination: false
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("karpentervet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on severity >= threshold: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. KP011,KP014)")
	demo := fs.Bool("demo", false, "Run against built-in insecure Karpenter manifests")
	listRules := fs.Bool("list-rules", false, "List all built-in rules and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "karpentervet %s\n", version)
		return 0
	}
	if *listRules {
		for _, r := range analyzer.Rules {
			fmt.Fprintf(stdout, "%-6s %-8s %-16s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, r.Title)
		}
		return 0
	}

	opts := analyzer.Options{Ignore: parseIgnoreList(*ignore)}
	var (
		res analyzer.Result
		err error
	)
	if *demo {
		res, err = analyzer.AnalyzeContent("demo/karpenter.yaml", demoKarpenter, opts)
	} else {
		targets := fs.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		if len(targets) == 1 && targets[0] == "-" {
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				fmt.Fprintf(stderr, "karpentervet: failed to read stdin: %v\n", readErr)
				return 2
			}
			res, err = analyzer.AnalyzeContent("stdin/karpenter.yaml", string(data), opts)
		} else {
			res, err = analyzer.AnalyzePaths(targets, opts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "karpentervet: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "karpentervet: unsupported format %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "karpentervet: %v\n", err)
		return 2
	}
	sev := parseSeverity(*failOn)
	if sev == "invalid" {
		fmt.Fprintf(stderr, "karpentervet: invalid -fail-on value %q\n", *failOn)
		return 2
	}
	if sev != "" && res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseIgnoreList(raw string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		if id := strings.ToUpper(strings.TrimSpace(part)); id != "" {
			m[id] = true
		}
	}
	return m
}

func parseSeverity(raw string) analyzer.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "":
		return ""
	case "critical":
		return analyzer.SeverityCritical
	case "high":
		return analyzer.SeverityHigh
	case "medium":
		return analyzer.SeverityMedium
	case "low":
		return analyzer.SeverityLow
	default:
		return "invalid"
	}
}
