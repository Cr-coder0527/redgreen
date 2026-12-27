package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With no docker binary on PATH every scanner is unavailable. The scan must
// fail, name the tools, and leave the previous report in place.
func TestScanFailsWhenScannersUnavailableKeepsReport(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	out := filepath.Join(dir, ".redgreen", "findings.sarif")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatal(err)
	}
	const previous = "previous report"
	if err := os.WriteFile(out, []byte(previous), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := scanDir(context.Background(), dir)
	if err == nil {
		t.Fatal("scan with no scanners available returned nil error")
	}
	if !strings.Contains(err.Error(), "gitleaks did not run") {
		t.Errorf("error does not name the skipped tool: %v", err)
	}

	got, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != previous {
		t.Errorf("previous report overwritten: %q", got)
	}
}

// The MCP tool shares scanDir, so it must fail the same way.
func TestMCPScanFailsWhenScannersUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if _, err := toolScan(context.Background(), dir, nil); err == nil {
		t.Fatal("MCP scan with no scanners available returned nil error")
	}
	if _, err := os.Stat(filepath.Join(dir, ".redgreen", "findings.sarif")); !os.IsNotExist(err) {
		t.Fatalf("MCP scan wrote a report on failure: stat err=%v", err)
	}
}
