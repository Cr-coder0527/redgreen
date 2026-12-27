package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

const idA = "0123456789abcdef0123456789abcdef"
const idB = "fedcba9876543210fedcba9876543210"

func TestParseRejectsSuppressionWithoutReason(t *testing.T) {
	for _, reason := range []string{`""`, `"   "`, `missing`} {
		body := `{"version":1,"findings":[],"suppress":[{"id":"` + idA + `"` + suffix(reason) + `}]}`
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("suppression with reason %s was accepted", reason)
		}
	}
}

func suffix(reason string) string {
	if reason == "missing" {
		return ""
	}
	return `,"reason":` + reason
}

func TestParseRejectsBadIDsVersionAndUnknownFields(t *testing.T) {
	cases := map[string]string{
		"short id":      `{"version":1,"findings":[{"id":"abc","rule":"r","path":"p"}]}`,
		"uppercase id":  `{"version":1,"findings":[{"id":"0123456789ABCDEF0123456789ABCDEF","rule":"r","path":"p"}]}`,
		"wrong version": `{"version":2,"findings":[]}`,
		"no version":    `{"findings":[]}`,
		"unknown field": `{"version":1,"findings":[],"snippet":"AKIA"}`,
		"trailing data": `{"version":1,"findings":[]} {}`,
		"dup finding":   `{"version":1,"findings":[{"id":"` + idA + `","rule":"r","path":"p"},{"id":"` + idA + `","rule":"r","path":"p"}]}`,
		"dup suppress":  `{"version":1,"suppress":[{"id":"` + idA + `","reason":"a"},{"id":"` + idA + `","reason":"b"}]}`,
	}
	for name, body := range cases {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted %s", name, body)
		}
	}
}

func TestParseAcceptsValidFile(t *testing.T) {
	body := `{"version":1,"findings":[{"id":"` + idA + `","rule":"gitleaks.aws","path":"app.env"}],` +
		`"suppress":[{"id":"` + idB + `","reason":"test fixture"}]}`
	f, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("valid baseline rejected: %v", err)
	}
	if !f.Contains(idA) || f.Contains(idB) {
		t.Errorf("Contains wrong: A=%v B=%v", f.Contains(idA), f.Contains(idB))
	}
	if reason, ok := f.Suppressed(idB); !ok || reason != "test fixture" {
		t.Errorf("Suppressed(B) = %q, %v", reason, ok)
	}
}

func TestLoadMissingIsNil(t *testing.T) {
	f, err := Load(t.TempDir())
	if err != nil || f != nil {
		t.Fatalf("missing baseline: got %v, %v; want nil, nil", f, err)
	}
}

func TestLoadRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"version":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("symlinked baseline was read")
	}
}

func TestLoadRefusesOversizedFile(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, MaxBytes+1)
	for i := range big {
		big[i] = ' '
	}
	copy(big, `{"version":1}`)
	if err := os.WriteFile(filepath.Join(dir, FileName), big, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("oversized baseline was read")
	}
}

func TestSaveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, &File{Version: Version}); err == nil {
		t.Fatal("Save followed a symlink")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Errorf("symlink target overwritten: %q", got)
	}
}

func TestBuildKeepsSuppressionsAndOmitsSnippets(t *testing.T) {
	prev := &File{Version: Version, Suppress: []Suppression{{ID: idB, Reason: "accepted risk"}}}
	findings := []finding.Finding{{
		ID:       idA,
		RuleID:   "gitleaks.aws-key",
		Message:  "AKIAIOSFODNN7EXAMPLE leaked here",
		Location: finding.Location{Path: "/src/config.env"},
		Properties: map[string]string{
			"snippet": "AWS_KEY=AKIAIOSFODNN7EXAMPLE",
		},
	}}
	f := Build(findings, prev)

	if len(f.Findings) != 1 || f.Findings[0].ID != idA || f.Findings[0].Rule != "gitleaks.aws-key" || f.Findings[0].Path != "config.env" {
		t.Fatalf("findings = %+v", f.Findings)
	}
	if len(f.Suppress) != 1 || f.Suppress[0].ID != idB || f.Suppress[0].Reason != "accepted risk" {
		t.Fatalf("suppressions not preserved: %+v", f.Suppress)
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "AKIA") {
		t.Errorf("baseline carries a secret value: %s", b)
	}
	if strings.Contains(string(b), "snippet") || strings.Contains(string(b), "leaked here") {
		t.Errorf("baseline carries snippet or message text: %s", b)
	}
}

func TestSaveThenLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := Build([]finding.Finding{{ID: idA, RuleID: "r", Location: finding.Location{Path: "a.go"}}}, nil)
	if err := Save(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || got == nil {
		t.Fatalf("Load after Save: %v, %v", got, err)
	}
	if !got.Contains(idA) {
		t.Errorf("round trip lost finding %s", idA)
	}
}
