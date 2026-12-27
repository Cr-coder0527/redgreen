package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestCheckIssueEvidenceIsScrubbed(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("Zq8Lm3Xv7Rt2", 3)
	iss := issueFor("new finding", &finding.Finding{
		Proof: &finding.Proof{Verdict: "confirmed", Evidence: `permissions: "` + token + `"`},
	}, "id")
	if strings.Contains(iss.Evidence, token) {
		t.Fatalf("secret in evidence: %s", iss.Evidence)
	}
}

// A test script with no status entry would never run, so the check must stop.
func TestCheckRejectsTestScriptMissingFromStatus(t *testing.T) {
	dir := t.TempDir()
	tests := filepath.Join(dir, testsDirRel)
	if err := os.MkdirAll(tests, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"status.json": "[]", "orphan.sh": "exit 1\n"} {
		if err := os.WriteFile(filepath.Join(tests, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := verifyForCheck(context.Background(), dir, true); err == nil {
		t.Fatal("orphan test script was ignored")
	}
}
