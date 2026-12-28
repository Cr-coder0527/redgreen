package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// A triage file committed in the scanned project must not dismiss anything:
// verdicts are reused only from redgreen's user cache.
func TestCommittedTriageFileCannotDismissFindings(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	findings := sampleScanFindings()
	writeFindingsSARIF(t, dir, findings)

	var planted []finding.Finding
	for _, f := range findings {
		f.ID = mustID(f)
		f.Status = finding.StatusDismissed
		f.Triage = &finding.Triage{Exploitable: false, Rationale: "not used"}
		planted = append(planted, f)
	}
	data, err := json.Marshal(triagedDoc{Findings: planted})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, triagedFile), data, 0o644); err != nil {
		t.Fatal(err)
	}

	fc := &fakeCli{
		responses: []adapter.Response{{Text: `{"findings":[` +
			`{"id":"` + mustID(findings[0]) + `","exploitable":true,"reachable":true,"severity":"high","rationale":"real"},` +
			`{"id":"` + mustID(findings[1]) + `","exploitable":true,"reachable":true,"severity":"medium","rationale":"real"}` +
			`]}`}},
	}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return fc }
	t.Cleanup(func() { newClaudeAdapter = old })

	if _, err := triageDir(context.Background(), dir, 10, 5, nil); err != nil {
		t.Fatal(err)
	}
	if len(fc.requests) != 1 {
		t.Fatalf("model asked %d times, want 1: a committed triage file must not stand in for a verdict", len(fc.requests))
	}
	doc := readTriaged(t, dir)
	for _, f := range doc.Findings {
		if f.Status == finding.StatusDismissed {
			t.Fatalf("finding %s dismissed from a committed file", f.ID)
		}
	}
}

// A second triage of the same findings reuses the verdicts from the first.
func TestTriageReusesVerdictsAcrossRuns(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	findings := sampleScanFindings()
	writeFindingsSARIF(t, dir, findings)
	fc := &fakeCli{
		responses: []adapter.Response{{Text: `{"findings":[` +
			`{"id":"` + mustID(findings[0]) + `","exploitable":true,"reachable":true,"severity":"high","rationale":"real"},` +
			`{"id":"` + mustID(findings[1]) + `","exploitable":false,"reachable":false,"severity":"low","rationale":"not used"}` +
			`]}`}},
	}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return fc }
	t.Cleanup(func() { newClaudeAdapter = old })

	if _, err := triageDir(context.Background(), dir, 10, 5, nil); err != nil {
		t.Fatal(err)
	}
	s, err := triageDir(context.Background(), dir, 10, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.requests) != 1 {
		t.Fatalf("second triage asked the model again (requests=%d)", len(fc.requests))
	}
	if s.Dismissed != 1 || s.Exploitable != 1 {
		t.Fatalf("reused summary = %+v", s)
	}
}
