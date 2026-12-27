package locktest_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// lockLines locks one finding per flagged line of app.conf.
func lockLines(t *testing.T, kind, pattern, content string, flagged ...int) (string, func() []locktest.State) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.conf"), content)
	var results []proof.Result
	for _, line := range flagged {
		results = append(results, proof.Result{
			FindingID: "f" + strconv.Itoa(line), Verdict: proof.VerdictConfirmed,
			Reproducer: &proof.Reproducer{Kind: kind, Files: map[string]string{
				"path": "app.conf", "pattern": pattern, "line": strconv.Itoa(line),
			}},
		})
	}
	b, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".redgreen/proofs.json"), string(b))
	r := locktest.NewRunner(generator.New())
	rep, err := r.Lock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Saved) != len(flagged) {
		t.Fatalf("saved %d of %d: %+v", len(rep.Saved), len(flagged), rep.Rejected)
	}
	return dir, func() []locktest.State {
		rep, err := r.Verify(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		var states []locktest.State
		for _, s := range rep.Saved {
			states = append(states, s.State)
		}
		return states
	}
}

func TestLinesAddedAboveStayRed(t *testing.T) {
	for _, kind := range []string{"pattern", "secret-regex"} {
		dir, verify := lockLines(t, kind, `run\("\$x"\)`, "a\nrun(\"$x\")\n", 2)
		writeFile(t, filepath.Join(dir, "app.conf"), "new\nnew\na\nrun(\"$x\")\n")
		if got := verify(); got[0] != locktest.StateRed {
			t.Errorf("%s: %v after adding lines above", kind, got)
		}
		writeFile(t, filepath.Join(dir, "app.conf"), "a\nsafe()\n")
		if got := verify(); got[0] != locktest.StateGreen {
			t.Errorf("%s: %v after the fix", kind, got)
		}
	}
}

// Reformatting a construct over several lines must not turn its test green:
// the problem is still there, only the line breaks moved.
func TestSplitConstructStaysRed(t *testing.T) {
	for _, c := range []struct {
		pattern, before, split string
	}{
		{`curl -u`, "curl -u admin\n", "curl \\\n  -u admin\n"},
		{`chmod 777`, "chmod 777 run.sh\n", "chmod \\\n  777 run.sh\n"},
	} {
		dir, verify := lockLines(t, "pattern", c.pattern, c.before, 1)
		writeFile(t, filepath.Join(dir, "app.conf"), c.split)
		if got := verify(); got[0] != locktest.StateRed {
			t.Errorf("%q split across lines: %v, want red", c.pattern, got)
		}
		writeFile(t, filepath.Join(dir, "app.conf"), "safe()\n")
		if got := verify(); got[0] != locktest.StateGreen {
			t.Errorf("%q after the fix: %v, want green", c.pattern, got)
		}
	}
}

// Three identical lines, two flagged: each fix turns one more test green.
func TestRepeatedLines(t *testing.T) {
	dir, verify := lockLines(t, "pattern", "add_header", "add_header\nadd_header\nadd_header\n", 2, 3)
	for _, c := range []struct {
		content string
		green   int
	}{
		{"add_header\nadd_header\nadd_header\n", 0},
		{"add_header\nadd_header\n", 1},
		{"add_header\n", 2},
		{"add_header\nadd_header\nadd_header\nadd_header\n", 0},
	} {
		writeFile(t, filepath.Join(dir, "app.conf"), c.content)
		green := 0
		for _, s := range verify() {
			if s == locktest.StateGreen {
				green++
			}
		}
		if green != c.green {
			t.Errorf("%q: %d green, want %d", c.content, green, c.green)
		}
	}
}
