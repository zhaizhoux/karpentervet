package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIModeFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "karpentervet 0.1.0") {
		t.Fatalf("version failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--list-rules"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "KP001") {
		t.Fatalf("list-rules failed: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"--demo"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on demo, got %d", code)
	}
	out.Reset()
	if code := run([]string{"--demo", "--format", "sarif", "--fail-on", "none"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"2.1.0"`) {
		t.Fatalf("sarif demo failed: code=%d", code)
	}
}
