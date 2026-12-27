package locktest_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// scanFinding is one finding in app.conf. Each line carries its own
// construct, so one finding's fix never changes another's.
type scanFinding struct {
	id      string
	line    int
	pattern string
}

// writeScan writes the latest scan (findings.sarif) and a proofs.json that
// confirms every finding in proved. IDs are computed the way the prove
// stage computes them, from the SARIF round trip.
func writeScan(t *testing.T, dir string, scanned []finding.Finding, proved []finding.Finding) {
	t.Helper()
	data, err := sarif.Write(scanned)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".redgreen", "findings.sarif"), string(data))
	var results []proof.Result
	for _, f := range proved {
		results = append(results, proof.Result{
			FindingID: stage1.Fingerprint(f),
			Verdict:   proof.VerdictConfirmed,
			Reproducer: &proof.Reproducer{Kind: "pattern", Files: map[string]string{
				"path": "app.conf", "pattern": f.Properties["pattern"], "line": strconv.Itoa(f.Location.StartLine),
			}},
		})
	}
	b, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".redgreen", "proofs.json"), string(b))
}

func newScanFinding(line int, pattern string) finding.Finding {
	return finding.Finding{
		Tool:       "opengrep",
		RuleID:     "rule-" + pattern,
		Message:    "construct " + pattern,
		Severity:   finding.SeverityHigh,
		Location:   finding.Location{Path: "app.conf", StartLine: line, EndLine: line},
		Status:     finding.StatusRaw,
		Properties: map[string]string{"pattern": pattern},
	}
}

func TestLockSkipsProofsNotInLatestScan(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.conf"), "add_header\nadd_footer\n")
	a := newScanFinding(1, "add_header")
	b := newScanFinding(2, "add_footer")
	// The latest scan only reports a. The proof for b is left over from an
	// earlier scan and must not produce a test.
	writeScan(t, dir, []finding.Finding{a}, []finding.Finding{a, b})

	rep, err := locktest.NewRunner(generator.New()).Lock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Saved) != 1 || rep.Saved[0].FindingID != stage1.Fingerprint(a) {
		t.Fatalf("saved = %+v, want only the finding in the latest scan", rep.Saved)
	}
	tests, _ := filepath.Glob(filepath.Join(dir, ".redgreen", "tests", "*.sh"))
	if len(tests) != 1 {
		t.Fatalf("test files = %v, want one", tests)
	}
}

func TestLockKeepsTestsForFixedFindings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.conf"), "add_header\nadd_footer\n")
	a := newScanFinding(1, "add_header")
	b := newScanFinding(2, "add_footer")
	writeScan(t, dir, []finding.Finding{a, b}, []finding.Finding{a, b})
	r := locktest.NewRunner(generator.New())
	if _, err := r.Lock(context.Background(), dir); err != nil {
		t.Fatal(err)
	}

	// Fix b, then lock again from a scan that no longer reports it.
	writeFile(t, filepath.Join(dir, "app.conf"), "add_header\nsafe()\n")
	writeScan(t, dir, []finding.Finding{a}, []finding.Finding{a, b})
	if _, err := r.Lock(context.Background(), dir); err != nil {
		t.Fatal(err)
	}

	// The test for the fixed finding must still be saved and guard it.
	rep, err := r.Verify(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]locktest.State{}
	for _, s := range rep.Saved {
		states[s.FindingID] = s.State
	}
	if len(states) != 2 {
		t.Fatalf("verify saw %v, want both tests kept", states)
	}
	if states[stage1.Fingerprint(a)] != locktest.StateRed {
		t.Errorf("still-present finding = %v, want red", states[stage1.Fingerprint(a)])
	}
	if states[stage1.Fingerprint(b)] != locktest.StateGreen {
		t.Errorf("fixed finding = %v, want green", states[stage1.Fingerprint(b)])
	}
}

func TestLockContinuesAfterGenerationError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.conf"), "add_header\n")
	good := newScanFinding(1, "add_header")
	// A pattern with no file and no construct cannot be generated.
	bad := finding.Finding{
		Tool:     "opengrep",
		RuleID:   "",
		Message:  "unlocatable",
		Severity: finding.SeverityHigh,
		Status:   finding.StatusRaw,
	}
	bad.Location.Path = ""
	badID := stage1.Fingerprint(bad)
	writeScan(t, dir, []finding.Finding{good, bad}, []finding.Finding{good})
	writeFile(t, filepath.Join(dir, ".redgreen", "proofs.json"), `[`+
		`{"findingId":"`+stage1.Fingerprint(good)+`","verdict":"confirmed","reproducer":{"kind":"pattern","files":{"path":"app.conf","pattern":"add_header","line":"1"}}},`+
		`{"findingId":"`+badID+`","verdict":"confirmed","reproducer":{"kind":"pattern","files":{}}}]`)

	rep, err := locktest.NewRunner(generator.New()).Lock(context.Background(), dir)
	if err != nil {
		t.Fatalf("Lock stopped at one bad finding: %v", err)
	}
	if len(rep.Saved) != 1 || rep.Saved[0].FindingID != stage1.Fingerprint(good) {
		t.Fatalf("saved = %+v, want the good finding", rep.Saved)
	}
	if len(rep.Failed) != 1 || rep.Failed[0].FindingID != badID {
		t.Fatalf("failed = %+v, want the bad finding recorded", rep.Failed)
	}
	if _, err := os.Stat(filepath.Join(dir, ".redgreen", "tests", "status.json")); err != nil {
		t.Fatalf("state not written after failure: %v", err)
	}
}
