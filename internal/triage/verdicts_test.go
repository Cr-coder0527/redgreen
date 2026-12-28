package triage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// judgeFake counts model calls and answers every finding in the prompt
// with the same verdict.
type judgeFake struct {
	calls int
	reply string
}

func (j *judgeFake) Name() string                    { return "fake" }
func (j *judgeFake) Available(context.Context) error { return nil }
func (j *judgeFake) Run(context.Context, adapter.Request) (adapter.Response, error) {
	j.calls++
	return adapter.Response{Text: j.reply}, nil
}

const notExploitable = `{"findings":[{"id":"f1","exploitable":false,"reachable":false,"severity":"low","rationale":"sanitised"},{"id":"f2","exploitable":true,"reachable":true,"severity":"high","rationale":"reachable"}]}`

func verdictFixtures() []finding.Finding {
	return []finding.Finding{
		{ID: "f1", Tool: "opengrep", RuleID: "r.one", Title: "one", Message: "m", Severity: finding.SeverityHigh, Location: finding.Location{Path: "a.py", StartLine: 1}, Status: finding.StatusRaw},
		{ID: "f2", Tool: "opengrep", RuleID: "r.two", Title: "two", Message: "m", Severity: finding.SeverityMedium, Location: finding.Location{Path: "b.py", StartLine: 2}, Status: finding.StatusRaw},
	}
}

func verdictOpts(cache *VerdictCache, model string, ctxText string) Options {
	return Options{
		BatchSize: 10,
		Verdicts:  cache,
		Model:     model,
		Tree:      "tree-a",
		Context:   func(finding.Finding) string { return ctxText },
	}
}

func TestVerdictsAreReusedWithoutAskingTheModel(t *testing.T) {
	dir := t.TempDir()
	fake := &judgeFake{reply: notExploitable}
	opt := verdictOpts(NewVerdictCache(dir), "claude", "ctx")

	first, err := Run(context.Background(), fake, verdictFixtures(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 {
		t.Fatalf("first run made %d calls, want 1", fake.calls)
	}

	second, err := Run(context.Background(), fake, verdictFixtures(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 {
		t.Fatalf("second run asked the model again (calls=%d)", fake.calls)
	}
	for i := range first.Findings {
		a, b := first.Findings[i], second.Findings[i]
		if a.Status != b.Status || a.Severity != b.Severity || a.Triage == nil || b.Triage == nil ||
			a.Triage.Rationale != b.Triage.Rationale || a.Triage.Exploitable != b.Triage.Exploitable {
			t.Fatalf("reused verdict differs for %s: %+v vs %+v", a.ID, a, b)
		}
	}
	if second.Findings[0].Status != finding.StatusDismissed {
		t.Fatalf("f1 status = %s, want dismissed", second.Findings[0].Status)
	}
}

// Changing the model, the redacted context or the prompt version must not
// reuse an earlier verdict.
func TestVerdictKeyCoversModelAndContext(t *testing.T) {
	dir := t.TempDir()
	fake := &judgeFake{reply: notExploitable}
	cache := NewVerdictCache(dir)

	if _, err := Run(context.Background(), fake, verdictFixtures(), verdictOpts(cache, "claude", "ctx")); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), fake, verdictFixtures(), verdictOpts(cache, "ollama:qwen3:8b", "ctx")); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 2 {
		t.Fatalf("other model reused a verdict (calls=%d)", fake.calls)
	}
	if _, err := Run(context.Background(), fake, verdictFixtures(), verdictOpts(cache, "claude", "changed context")); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 3 {
		t.Fatalf("changed context reused a verdict (calls=%d)", fake.calls)
	}
}

// The model may read any file in the project, so a verdict made for one tree
// state must not be reused after another file changed.
func TestVerdictKeyCoversTreeState(t *testing.T) {
	dir := t.TempDir()
	fake := &judgeFake{reply: notExploitable}
	cache := NewVerdictCache(dir)

	opt := verdictOpts(cache, "claude", "ctx")
	if _, err := Run(context.Background(), fake, verdictFixtures(), opt); err != nil {
		t.Fatal(err)
	}
	opt.Tree = "tree-b"
	if _, err := Run(context.Background(), fake, verdictFixtures(), opt); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 2 {
		t.Fatalf("changed tree reused a verdict (calls=%d)", fake.calls)
	}
	opt.Tree = "tree-a"
	if _, err := Run(context.Background(), fake, verdictFixtures(), opt); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 2 {
		t.Fatalf("unchanged tree did not reuse its verdict (calls=%d)", fake.calls)
	}
}

// Without a tree state nothing can be proven unchanged, so nothing is reused.
func TestNoTreeStateMeansNoReuse(t *testing.T) {
	cache := NewVerdictCache(t.TempDir())
	fake := &judgeFake{reply: notExploitable}
	opt := verdictOpts(cache, "claude", "ctx")
	opt.Tree = ""
	for i := 0; i < 2; i++ {
		if _, err := Run(context.Background(), fake, verdictFixtures(), opt); err != nil {
			t.Fatal(err)
		}
	}
	if fake.calls != 2 {
		t.Fatalf("calls = %d, want 2 without a tree state", fake.calls)
	}
}

// Without a cache nothing is reused, and a failed write never fails a run.
func TestNoCacheMeansNoReuse(t *testing.T) {
	fake := &judgeFake{reply: notExploitable}
	for i := 0; i < 2; i++ {
		if _, err := Run(context.Background(), fake, verdictFixtures(), verdictOpts(nil, "claude", "ctx")); err != nil {
			t.Fatal(err)
		}
	}
	if fake.calls != 2 {
		t.Fatalf("calls = %d, want 2 without a cache", fake.calls)
	}

	// the cache directory cannot be created under a regular file
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), fake, verdictFixtures(), verdictOpts(NewVerdictCache(filepath.Join(blocker, "x")), "claude", "ctx")); err != nil {
		t.Fatalf("unwritable cache failed the run: %v", err)
	}
}
