package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// section returns the body of a "## name" section, up to the next "## ".
func section(md, name string) string {
	head := "\n## " + name + "\n"
	i := strings.Index("\n"+md, head)
	if i < 0 {
		return ""
	}
	rest := ("\n" + md)[i+len(head):]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		return rest[:j]
	}
	return rest
}

func proofFinding(id, title string, status finding.Status, verdict string) finding.Finding {
	f := finding.Finding{ID: id, Tool: "opengrep", RuleID: id, Title: title, Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "Dockerfile", StartLine: 3}, Status: status}
	if verdict != "" {
		f.Proof = &finding.Proof{Verdict: verdict, Oracle: "config", Evidence: "Dockerfile final stage sets USER app"}
	}
	return f
}

func TestSummarizeCountsTriageOnlyWithTriageVerdict(t *testing.T) {
	f := proofFinding("c", "Confirmed by proof", finding.StatusConfirmed, "confirmed")
	s := Summarize([]finding.Finding{f})
	if s.Triaged != 0 || s.Untriaged != 1 {
		t.Fatalf("triaged=%d untriaged=%d, want 0 and 1 without a triage verdict", s.Triaged, s.Untriaged)
	}
	if s.Confirmed != 1 {
		t.Fatalf("confirmed=%d, want 1", s.Confirmed)
	}
}

func TestSummarizeSeparatesProofBuckets(t *testing.T) {
	triaged := proofFinding("d", "Dismissed by triage", finding.StatusDismissed, "")
	triaged.Triage = &finding.Triage{Exploitable: false, Rationale: "not reachable"}
	findings := []finding.Finding{
		proofFinding("c", "Confirmed", finding.StatusConfirmed, "confirmed"),
		proofFinding("r", "Refuted", finding.StatusRaw, "refuted"),
		proofFinding("i", "Inconclusive", finding.StatusRaw, "inconclusive"),
		triaged,
		proofFinding("u", "Unproven", finding.StatusRaw, ""),
	}
	s := Summarize(findings)
	want := Summary{Total: 5, Confirmed: 1, Refuted: 1, Inconclusive: 1, Dismissed: 1, Unproven: 1, Triaged: 1, Untriaged: 4}
	if s.Total != want.Total || s.Confirmed != want.Confirmed || s.Refuted != want.Refuted ||
		s.Inconclusive != want.Inconclusive || s.Dismissed != want.Dismissed || s.Unproven != want.Unproven ||
		s.Triaged != want.Triaged || s.Untriaged != want.Untriaged {
		t.Fatalf("summary = %+v, want %+v", s, want)
	}
}

func TestMarkdownSeparatesSectionsAndShowsProof(t *testing.T) {
	md := Markdown([]finding.Finding{
		proofFinding("r", "Refuted rule", finding.StatusRaw, "refuted"),
		proofFinding("i", "Inconclusive rule", finding.StatusRaw, "inconclusive"),
		proofFinding("c", "Confirmed rule", finding.StatusConfirmed, "confirmed"),
		proofFinding("u", "Unproven rule", finding.StatusRaw, ""),
	})
	for name, title := range map[string]string{
		"Confirmed":    "Confirmed rule",
		"Inconclusive": "Inconclusive rule",
		"Unproven":     "Unproven rule",
		"Refuted":      "Refuted rule",
	} {
		body := section(md, name)
		if !strings.Contains(body, "### "+title) {
			t.Errorf("section %q does not hold %q:\n%s", name, title, md)
		}
	}
	if !strings.Contains(section(md, "Refuted"), "- Proof: refuted (oracle: config)") {
		t.Errorf("refuted finding lacks its proof verdict:\n%s", md)
	}
	if !strings.Contains(section(md, "Refuted"), "- Evidence: Dockerfile final stage sets USER app") {
		t.Errorf("refuted finding lacks its evidence:\n%s", md)
	}
	if strings.Contains(section(md, "Dismissed"), "Refuted rule") {
		t.Errorf("refuted finding listed as dismissed:\n%s", md)
	}
	if !strings.Contains(md, "- Refuted: 1") || !strings.Contains(md, "- Inconclusive: 1") {
		t.Errorf("summary lacks proof counts:\n%s", md)
	}
}

func TestMarkdownScrubsProofEvidence(t *testing.T) {
	f := proofFinding("s", "Leaky evidence", finding.StatusRaw, "inconclusive")
	f.Proof.Evidence = `password = "` + "hunter" + "2" + "Swordfish9" + `"`
	md := Markdown([]finding.Finding{f})
	if strings.Contains(md, "Swordfish9") {
		t.Fatalf("markdown kept a secret from proof evidence:\n%s", md)
	}
}

func TestMarkdownNoTriageOmitsTriagedCount(t *testing.T) {
	md := Markdown([]finding.Finding{proofFinding("c", "Confirmed rule", finding.StatusConfirmed, "confirmed")})
	if !strings.Contains(md, "- Triaged: 0\n") || !strings.Contains(md, "- Untriaged: 1\n") {
		t.Fatalf("skipped triage must report triaged 0:\n%s", md)
	}
}

func TestSARIFCarriesProofBucketAndEvidence(t *testing.T) {
	data, err := SARIF([]finding.Finding{proofFinding("r", "Refuted rule", finding.StatusRaw, "refuted")})
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	p := log.Runs[0].Results[0].Properties
	if p["bucket"] != "refuted" || p["proofVerdict"] != "refuted" || p["proofOracle"] != "config" ||
		p["proofEvidence"] != "Dockerfile final stage sets USER app" {
		t.Fatalf("sarif properties = %v", p)
	}
}
