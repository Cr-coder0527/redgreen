package report

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestSARIFCarriesPartialFingerprint(t *testing.T) {
	out, err := SARIF([]finding.Finding{{ID: "abc123", RuleID: "r"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"redgreen/v1": "abc123"`) {
		t.Fatalf("no partial fingerprint:\n%s", out)
	}
}
