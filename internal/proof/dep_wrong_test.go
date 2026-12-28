package proof

import (
	"context"
	"testing"
)

func TestCmpVersionsPrereleaseOrder(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"2.0.0rc1", "2.0.0", -1},
		{"2.0.0a1", "2.0.0b1", -1},
		{"2.0.0rc9", "2.0.0rc10", -1},
		{"2.0.0rc10", "2.0.0rc9", 1},
		{"2.0.0rc10", "2.0.0", -1},
		{"1.0.2a", "1.0.2", 1},
		{"1.0.2a", "1.0.2b", -1},
	} {
		if got := cmpVersionStrings(tt.a, tt.b); got != tt.want {
			t.Errorf("cmpVersionStrings(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestDepPEP440PrereleaseFlagged(t *testing.T) {
	for _, tt := range []struct {
		name, path, content, msg string
		verdict                  Verdict
	}{
		{"requirements rc below release", "requirements.txt", "a==2.0.0rc1\n",
			"Package: a\nInstalled Version: 2.0.0rc1\nFixed Version: 2.0.0", VerdictConfirmed},
		{"lock rc below release", "package-lock.json", `{"packages": {"node_modules/a": {"version": "2.0.0rc1"}}}`,
			"Package: a\nInstalled Version: 2.0.0rc1\nFixed Version: 2.0.0", VerdictConfirmed},
		{"rc9 below rc10", "requirements.txt", "a==2.0.0rc9\n",
			"Package: a\nInstalled Version: 2.0.0rc9\nFixed Version: 2.0.0rc10", VerdictConfirmed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, tt.path, tt.content)
			res, err := depOracle{}.Prove(context.Background(), dir, depFinding("trivy", tt.path, tt.msg))
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			if res.Verdict != tt.verdict {
				t.Fatalf("verdict = %s, want %s (evidence: %s)", res.Verdict, tt.verdict, res.Evidence)
			}
		})
	}
}

// A moved lockfile is not a fixed one: the finding is not refuted.
func TestDepMissingManifestNotRefuted(t *testing.T) {
	dir := t.TempDir()
	res, err := depOracle{}.Prove(context.Background(), dir,
		depFinding("trivy", "package-lock.json", "Package: a\nInstalled Version: 2.0.0\nFixed Version: 2.0.2"))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %s, want inconclusive (evidence: %s)", res.Verdict, res.Evidence)
	}
}

// Lockfile v1 nests dependencies under their parents; a nested copy is a copy.
func TestDepLockfileV1NestedCopy(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "package-lock.json",
		`{"dependencies": {"b": {"version": "1.0.0", "dependencies": {"a": {"version": "2.0.0"}}}}}`)
	res, err := depOracle{}.Prove(context.Background(), dir,
		depFinding("trivy", "package-lock.json", "Package: a\nInstalled Version: 2.0.0\nFixed Version: 2.0.2"))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
}

// A pre-release pin still yields a lock test, so its range must be
// expressible.
func TestDepPrereleaseReproducerRange(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "requirements.txt", "a==2.0.0rc1\n")
	res, err := depOracle{}.Prove(context.Background(), dir,
		depFinding("trivy", "requirements.txt", "Package: a\nInstalled Version: 2.0.0rc1\nFixed Version: 2.0.0"))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if res.Reproducer == nil {
		t.Fatalf("no reproducer (evidence: %s)", res.Evidence)
	}
	if got := res.Reproducer.Files["range"]; got != "0..2.0.0rc1" {
		t.Fatalf("range = %q, want 0..2.0.0rc1", got)
	}
}
