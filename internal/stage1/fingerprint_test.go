package stage1

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func snip(rule, path string, line int, code string) finding.Finding {
	return finding.Finding{
		Tool:       "semgrep",
		RuleID:     rule,
		Message:    "unsafe call",
		Severity:   finding.SeverityHigh,
		Location:   finding.Location{Path: path, StartLine: line},
		Properties: map[string]string{"snippet": code},
	}
}

func TestDedupIDSurvivesInsertionAbove(t *testing.T) {
	before := Dedup([]finding.Finding{snip("R1", "a.go", 3, "x := eval(input)")})
	after := Dedup([]finding.Finding{snip("R1", "a.go", 12, "x := eval(input)")})
	if before[0].ID != after[0].ID {
		t.Fatalf("id moved with the line: %s -> %s", before[0].ID, after[0].ID)
	}
}

func TestDedupKeepsIdenticalConstructsApart(t *testing.T) {
	out := Dedup([]finding.Finding{
		snip("R1", "a.go", 3, "x := eval(input)"),
		snip("R1", "a.go", 9, "x := eval(input)"),
	})
	if len(out) != 2 || out[0].ID == out[1].ID {
		t.Fatalf("identical constructs must keep distinct ids: %+v", out)
	}
}

func TestDedupIDStableAcrossRescans(t *testing.T) {
	first := Dedup([]finding.Finding{
		snip("R1", "a.go", 3, "x := eval(input)"),
		snip("R2", "b.go", 7, "os.Exec(cmd)"),
	})
	again := Dedup([]finding.Finding{
		snip("R2", "b.go", 7, "os.Exec(cmd)"),
		snip("R1", "a.go", 3, "x := eval(input)"),
	})
	if first[0].ID != again[0].ID || first[1].ID != again[1].ID {
		t.Fatal("rescan with the same issues changed ids")
	}
}
