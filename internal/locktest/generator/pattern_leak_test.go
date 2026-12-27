package generator

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// The fake value is joined from pieces so no literal secret sits in source.
var leakFakeValue = "q8Zt" + "Xw3LmVb" + "R7kePd2Yc"

const leakFile = "app/client.py"

func leakLine(value string) string {
	return `client = Client(api_key="` + value + `")`
}

func writeLeakProject(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, leakFile), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{
		Tool:     "opengrep",
		RuleID:   "python.requests.client-setup",
		Title:    "Hardcoded key passed to client",
		Message:  "Hardcoded key passed to client constructor",
		Severity: finding.SeverityHigh,
		Location: finding.Location{Path: leakFile, StartLine: 2, EndLine: 2},
		Status:   finding.StatusRaw,
		Properties: map[string]string{
			"snippet": leakLine(leakFakeValue),
		},
	}
	f.ID = "leak-1"
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := sarif.Write([]finding.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runScript runs a generated test with sh and reports its exit code.
func runScript(t *testing.T, dir, rel string) int {
	t.Helper()
	cmd := exec.Command("sh", rel)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	t.Fatalf("run %s: %v\n%s", rel, err, out)
	return -1
}

func TestPatternLockNeverWritesSecretValue(t *testing.T) {
	dir := writeLeakProject(t, "import os\n"+leakLine(leakFakeValue)+"\n")
	ctx := context.Background()

	if _, err := proof.NewRunner(proof.Oracles()).Run(ctx, dir); err != nil {
		t.Fatal(err)
	}
	rep, err := locktest.NewRunner(New()).Lock(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Saved) != 1 {
		t.Fatalf("saved %d tests, want 1 (rejected: %+v)", len(rep.Saved), rep.Rejected)
	}
	rel := rep.Saved[0].Path

	// every file redgreen writes under .redgreen, tests included
	err = filepath.WalkDir(filepath.Join(dir, ".redgreen"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), leakFakeValue) {
			t.Errorf("%s holds the secret value", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rel, ".redgreen/tests/") {
		t.Fatalf("generated test %s is outside .redgreen/tests", rel)
	}

	// red while the value is present, including after the lines move
	if code := runScript(t, dir, rel); code == 0 {
		t.Fatal("test is green while the secret is present")
	}
	moved := "import os\nimport sys\n\n" + leakLine(leakFakeValue) + "\n"
	if err := os.WriteFile(filepath.Join(dir, leakFile), []byte(moved), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runScript(t, dir, rel); code == 0 {
		t.Fatal("test went green after the lines moved, secret still present")
	}

	// green once the value is removed
	fixed := "import os\n" + `client = Client(api_key=os.environ["API_KEY"])` + "\n"
	if err := os.WriteFile(filepath.Join(dir, leakFile), []byte(fixed), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runScript(t, dir, rel); code != 0 {
		t.Fatalf("test exit %d after the secret was removed, want 0", code)
	}
	vr, err := locktest.NewRunner(New()).Verify(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(vr.Saved) != 1 || vr.Saved[0].State != locktest.StateGreen {
		t.Fatalf("verify after fix = %+v, want one green test", vr.Saved)
	}
}

// A proof from 0.5.1 carries the value in its pattern. Generating from it
// must fail rather than copy the value into a test.
func TestPatternGenerateRefusesLegacyLiteral(t *testing.T) {
	dir := writeLeakProject(t, leakLine(leakFakeValue)+"\n")
	legacy := proof.Result{
		FindingID: "leak-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "pattern",
			Command: []string{"grep", "-nE", "x", leakFile},
			Files: map[string]string{
				"path":    leakFile,
				"pattern": `api_key[[:space:]]*=[[:space:]]*"` + leakFakeValue + `"`,
				"line":    "2",
			},
		},
	}
	f := finding.Finding{ID: "leak-1", RuleID: "python.requests.client-setup", Location: finding.Location{Path: leakFile, StartLine: 2}}
	tst, err := New().Generate(context.Background(), dir, f, legacy)
	if err == nil {
		if strings.Contains(string(tst.Content), leakFakeValue) {
			t.Fatal("legacy proof's secret value was written into a test")
		}
		t.Fatal("generate accepted a pattern that holds a secret value")
	}
}
