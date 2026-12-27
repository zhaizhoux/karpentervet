package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeAllRules(t *testing.T) {
	doc := `apiVersion: karpenter.sh/v1beta1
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
  userData: |
    #!/bin/bash
    export API_TOKEN="demoplaceholder12345"
`
	res, err := AnalyzeContent("karpenter.yaml", doc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]bool)
	for _, f := range res.Findings {
		found[f.RuleID] = true
	}
	for _, r := range Rules {
		if !found[r.ID] {
			t.Errorf("expected rule %s to trigger, found=%v", r.ID, found)
		}
	}
}

func TestAnalyzeCleanAndFilter(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "other.yaml"), []byte("apiVersion: v1\nkind: Pod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	clean := `apiVersion: karpenter.sh/v1
kind: NodePool
metadata:
  name: prod
spec:
  limits:
    cpu: 100
  disruption:
    expireAfter: 720h
    budgets:
      - nodes: "10%"
`
	if err := os.WriteFile(filepath.Join(dir, "np.yaml"), []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 clean file, got files=%d findings=%+v", res.FilesScanned, res.Findings)
	}
}
