package fingerprint

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func code(rule, path string, line int, snippet string) finding.Finding {
	return finding.Finding{
		Tool:       "semgrep",
		RuleID:     rule,
		Message:    "msg",
		Location:   finding.Location{Path: path, StartLine: line},
		Properties: map[string]string{"snippet": snippet},
	}
}

func one(t *testing.T, f finding.Finding) string {
	t.Helper()
	return IDs([]finding.Finding{f})[0]
}

func TestIDSurvivesInsertionAbove(t *testing.T) {
	before := []finding.Finding{code("R1", "a.go", 3, "x := eval(input)")}
	after := []finding.Finding{code("R1", "a.go", 9, "x := eval(input)")}
	if IDs(before)[0] != IDs(after)[0] {
		t.Fatal("id changed after lines were inserted above the finding")
	}
}

func TestIdenticalConstructsStayDistinct(t *testing.T) {
	fs := []finding.Finding{
		code("R1", "a.go", 3, "x := eval(input)"),
		code("R1", "a.go", 9, "x := eval(input)"),
	}
	ids := IDs(fs)
	if ids[0] == ids[1] {
		t.Fatal("two identical constructs in one file share an id")
	}
	moved := []finding.Finding{
		code("R1", "a.go", 5, "x := eval(input)"),
		code("R1", "a.go", 15, "x := eval(input)"),
	}
	got := IDs(moved)
	if got[0] != ids[0] || got[1] != ids[1] {
		t.Fatal("occurrence ids changed when both constructs moved together")
	}
}

func TestStableAcrossRescans(t *testing.T) {
	a := []finding.Finding{
		code("R1", "a.go", 3, "x := eval(input)"),
		code("R2", "b.go", 7, "os.Exec(cmd)"),
		code("R1", "a.go", 9, "x := eval(input)"),
	}
	b := []finding.Finding{a[2], a[0], a[1]} // same issues, reported in another order
	idsA, idsB := IDs(a), IDs(b)
	if idsA[0] != idsB[1] || idsA[1] != idsB[2] || idsA[2] != idsB[0] {
		t.Fatal("ids depend on report order")
	}
}

func TestIgnoresToolAndWhitespace(t *testing.T) {
	a := code("R1", "a.go", 3, "x :=   eval(input)")
	b := code("R1", "./a.go", 3, "x := eval(input)")
	b.Tool = "other"
	if one(t, a) != one(t, b) {
		t.Fatal("tool, path prefix or spacing changed the id")
	}
}

func TestDependencyFallbackUsesPackageVersion(t *testing.T) {
	dep := func(msg string, line int) finding.Finding {
		return finding.Finding{
			Tool:     "osv-scanner",
			RuleID:   "GHSA-1",
			Message:  msg,
			Location: finding.Location{Path: "go.mod", StartLine: line},
		}
	}
	base := one(t, dep("Package 'example.com/lib@1.0.0' is vulnerable", 4))
	if base != one(t, dep("Package 'example.com/lib@1.0.0' is vulnerable", 0)) {
		t.Fatal("dependency id depends on a line number it does not have")
	}
	if base == one(t, dep("Package 'example.com/lib@1.2.0' is vulnerable", 4)) {
		t.Fatal("a different package version kept the same id")
	}
}

func TestNoRawSecretInID(t *testing.T) {
	secret := finding.Finding{
		Tool:       "gitleaks",
		RuleID:     "generic-password",
		Message:    "hardcoded password",
		Location:   finding.Location{Path: "cfg.go", StartLine: 2},
		Properties: map[string]string{"snippet": `password = "hunter2"`},
	}
	scrubbed := secret
	scrubbed.Properties = map[string]string{"snippet": `password = "<redacted>"`}
	id := one(t, secret)
	if strings.Contains(id, "hunter2") {
		t.Fatal("raw value leaked into id")
	}
	if id != one(t, scrubbed) {
		t.Fatal("id of a raw snippet differs from the id of its scrubbed form")
	}
}
