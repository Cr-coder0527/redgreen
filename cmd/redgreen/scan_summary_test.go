package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// A scan that skipped checkov because there is no infrastructure must say so,
// both in the CLI line and in the MCP structured output.
func TestScanSummaryReportsCheckovNotRun(t *testing.T) {
	s := &scanSummary{Findings: 2, ToolsRan: 4, Path: "p/.redgreen/findings.sarif", NotRun: []string{"checkov"}}
	if !strings.Contains(s.text(), "checkov not run: no infrastructure files") {
		t.Fatalf("text does not explain checkov was skipped: %q", s.text())
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"notRun":["checkov"]`) {
		t.Fatalf("structured output does not list checkov as not run: %s", raw)
	}
}

func TestScanSummaryOmitsNotRunWhenEverythingRan(t *testing.T) {
	s := &scanSummary{Findings: 0, ToolsRan: 5, Path: "p"}
	if strings.Contains(s.text(), "not run") {
		t.Fatalf("text mentions a tool that ran: %q", s.text())
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "notRun") {
		t.Fatalf("structured output lists notRun when nothing was skipped: %s", raw)
	}
}
