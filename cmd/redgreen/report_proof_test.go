package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// writeScanWithProofs writes a scan of two findings and a proofs file that
// gives the first one the verdict in proofJSON. No triage file is written.
func writeScanWithProofs(t *testing.T, verdict string) (dir string, ids []string) {
	t.Helper()
	dir = t.TempDir()
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	scan := []finding.Finding{
		{Tool: "opengrep", RuleID: "docker.root", Title: "Runs as root", Message: "m", Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "Dockerfile", StartLine: 3}},
		{Tool: "opengrep", RuleID: "docker.latest", Title: "Latest tag", Message: "m", Severity: finding.SeverityLow,
			Location: finding.Location{Path: "Dockerfile", StartLine: 1}},
	}
	data, err := sarif.Write(scan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, err := sarif.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range parsed {
		ids = append(ids, stage1.Fingerprint(f))
	}
	proofs := `{"results":[{"result":{"findingId":"` + ids[0] + `","oracle":"config","verdict":"` + verdict +
		`","evidence":"Dockerfile final stage sets USER app"}}]}`
	if err := os.WriteFile(filepath.Join(rg, "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, ids
}

func TestReportWithoutTriageCountsNoTriaged(t *testing.T) {
	dir, _ := writeScanWithProofs(t, "confirmed")
	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Triaged != 0 || s.Untriaged != 2 || s.Confirmed != 1 {
		t.Fatalf("triaged=%d untriaged=%d confirmed=%d, want 0 2 1", s.Triaged, s.Untriaged, s.Confirmed)
	}
}

func TestReportRefutedIsNotActive(t *testing.T) {
	dir, _ := writeScanWithProofs(t, "refuted")
	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Refuted != 1 || s.Unproven != 1 {
		t.Fatalf("refuted=%d unproven=%d, want 1 and 1", s.Refuted, s.Unproven)
	}
	md, err := os.ReadFile(filepath.Join(dir, reportMDFile))
	if err != nil {
		t.Fatal(err)
	}
	refuted := sectionBody(string(md), "Refuted")
	if !strings.Contains(refuted, "### Runs as root") || !strings.Contains(refuted, "- Evidence: Dockerfile final stage sets USER app") {
		t.Fatalf("refuted section lacks the finding or its evidence:\n%s", md)
	}
	if strings.Contains(sectionBody(string(md), "Unproven"), "Runs as root") {
		t.Fatalf("refuted finding listed as unproven:\n%s", md)
	}
}

func TestReportMCPStructuredKeepsOldFieldsAndAddsBuckets(t *testing.T) {
	dir, _ := writeScanWithProofs(t, "inconclusive")
	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"total", "confirmed", "dismissed", "untriaged", "markdownPath", "sarifPath",
		"triaged", "inconclusive", "refuted", "unproven"} {
		if _, ok := got[k]; !ok {
			t.Errorf("structured output lacks %q: %s", k, data)
		}
	}
	if got["inconclusive"] != float64(1) {
		t.Errorf("inconclusive = %v, want 1", got["inconclusive"])
	}
}

// sectionBody returns the text of a "## name" section of a markdown report.
func sectionBody(md, name string) string {
	head := "\n## " + name + "\n"
	i := strings.Index("\n"+md, head)
	if i < 0 {
		return ""
	}
	rest := ("\n" + md)[i+len(head):]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		return rest[:j]
	}
	return rest
}
