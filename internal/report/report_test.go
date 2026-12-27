package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/karpentervet/internal/analyzer"
)

func TestWriteFormats(t *testing.T) {
	sample := analyzer.Result{
		FilesScanned: 1,
		Scores:       []analyzer.FileScore{{File: "np.yaml", Score: 72, Grade: "WEAK", Findings: 2}},
		Findings: []analyzer.Finding{
			{RuleID: "KP001", Severity: analyzer.SeverityCritical, File: "np.yaml", Line: 8, Message: "IMDSv1 enabled", Fix: "Set httpTokens: required"},
			{RuleID: "KP014", Severity: analyzer.SeverityLow, File: "np.yaml", Line: 2, Message: "Deprecated Provisioner", Fix: "Use NodePool"},
		},
	}
	var tb bytes.Buffer
	if err := WriteTable(&tb, sample); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "KP001") {
		t.Fatalf("unexpected table: %s", tb.String())
	}
	var jb bytes.Buffer
	if err := WriteJSON(&jb, sample); err != nil {
		t.Fatal(err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Summary.Critical != 1 {
		t.Fatalf("unexpected summary: %+v", parsed.Summary)
	}
	var sb bytes.Buffer
	if err := WriteSARIF(&sb, sample, "0.1.0"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sb.String(), `"2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0")
	}
}

func TestWriteTableEmptyAndPass(t *testing.T) {
	var empty bytes.Buffer
	if err := WriteTable(&empty, analyzer.Result{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), "No Karpenter manifests found") {
		t.Fatalf("unexpected empty: %s", empty.String())
	}
	var pass bytes.Buffer
	if err := WriteTable(&pass, analyzer.Result{FilesScanned: 1, Scores: []analyzer.FileScore{{File: "np.yaml", Score: 100, Grade: "HARDENED"}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pass.String(), "PASS") {
		t.Fatalf("unexpected pass: %s", pass.String())
	}
}
