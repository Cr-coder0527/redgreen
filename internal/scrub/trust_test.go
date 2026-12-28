package scrub

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestEveryTextFieldIsScrubbed(t *testing.T) {
	const secret = "q7Lm2Xv9Tn4Rb8Kd3Fh6Wz1"
	f := finding.Finding{
		Message:    "Package 'broken " + secret,
		Title:      "found " + secret,
		Properties: map[string]string{"lines": "run " + secret},
		Triage:     &finding.Triage{Rationale: "the value " + secret + " is live"},
		Proof:      &finding.Proof{Evidence: "token=" + secret},
	}
	triage := f.Triage
	Finding(&f)
	for name, got := range map[string]string{"message": f.Message, "title": f.Title, "lines": f.Properties["lines"], "rationale": f.Triage.Rationale, "evidence": f.Proof.Evidence} {
		if strings.Contains(got, secret) {
			t.Errorf("%s kept the value: %q", name, got)
		}
	}
	if !strings.Contains(triage.Rationale, secret) {
		t.Error("the caller's verdict was changed")
	}
	msg := "Package 'lodash@4.17.15' is vulnerable to 'GHSA-35jh-r3h4-6jhm', see https://osv.dev/GHSA-35jh-r3h4-6jhm."
	if got := Message(msg); got != msg {
		t.Errorf("dependency message changed: %q", got)
	}
}
