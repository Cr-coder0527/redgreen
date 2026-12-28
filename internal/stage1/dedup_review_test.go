package stage1

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

func secretAt(tool, rule, snippet string) finding.Finding {
	return finding.Finding{Tool: tool, RuleID: rule, Message: "secret",
		Location:   finding.Location{Path: "cfg.env", StartLine: 5},
		Properties: map[string]string{"snippet": snippet}}
}

// A line holding two secrets must not fold two scanners' reports into one.
func TestDedupKeepsBothSecretsOfATwoSecretLine(t *testing.T) {
	got := Dedup([]finding.Finding{
		secretAt("gitleaks", "aws-access-token", "<redacted>"),
		secretAt("opengrep", "generic.secrets.password", `a = "<redacted>"; pw = "<redacted>"`),
	})
	if len(got) != 2 {
		t.Fatalf("merged to %d findings, want 2", len(got))
	}
}

func TestDependencyIDSurvivesScannerSetAndRoundTrip(t *testing.T) {
	osv := finding.Finding{Tool: "osv-scanner", RuleID: "GHSA-bbbb-bbbb-bbbb",
		Message:  "Package 'example.com/lib@1.0.0' is vulnerable to 'GHSA-bbbb-bbbb-bbbb' (also known as 'CVE-2023-1111').",
		Location: finding.Location{Path: "go.mod", StartLine: 3}}
	trivy := finding.Finding{Tool: "trivy", RuleID: "CVE-2023-1111",
		Message:  "Package: example.com/lib\nInstalled Version: 1.0.0\nVulnerability CVE-2023-1111",
		Location: finding.Location{Path: "go.mod", StartLine: 3}}
	var ids []string
	for _, set := range [][]finding.Finding{{osv}, {trivy}, {osv, trivy}} {
		out := Dedup(set)
		data, err := sarif.Write(out)
		if err != nil {
			t.Fatal(err)
		}
		back, err := sarif.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if back[0].ID != out[0].ID {
			t.Errorf("%s: id changed on round trip: %s -> %s", out[0].Tool, out[0].ID, back[0].ID)
		}
		ids = append(ids, back[0].ID)
	}
	if ids[0] != ids[1] || ids[0] != ids[2] {
		t.Errorf("ids differ by scanner set: %v", ids)
	}
}

// One secret reported by gitleaks and by two overlapping opengrep rules is
// one finding: each snippet shows a single value, so the reports agree.
func TestDedupMergesOneSecretReportedByTwoRulesOfOneScanner(t *testing.T) {
	got := Dedup([]finding.Finding{
		secretAt("gitleaks", "generic-api-key", "<redacted>"),
		secretAt("opengrep", "generic.secrets.password", `password = "<redacted>"`),
		secretAt("opengrep", "generic.secrets.hardcoded", `password = "<redacted>"`),
	})
	if len(got) != 1 {
		t.Fatalf("got %d findings for one secret, want 1: %+v", len(got), got)
	}
}
