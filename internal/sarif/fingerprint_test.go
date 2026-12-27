package sarif

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
)

func withSnippet(rule, path string, line int, code string) finding.Finding {
	return finding.Finding{
		Tool:       "semgrep",
		RuleID:     rule,
		Message:    "unsafe call",
		Severity:   finding.SeverityHigh,
		Location:   finding.Location{Path: path, StartLine: line},
		Properties: map[string]string{"snippet": code},
	}
}

func TestWriteEmitsPartialFingerprints(t *testing.T) {
	fs := []finding.Finding{withSnippet("R1", "a.go", 3, "x := eval(input)")}
	data, err := Write(fs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"redgreen/v1"`) {
		t.Fatalf("no partialFingerprints in output:\n%s", data)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if back[0].ID == "" || back[0].ID != fingerprint.IDs(fs)[0] {
		t.Fatalf("parsed id %q does not match written id", back[0].ID)
	}
}

// Reports written before 0.6.0 carry no partialFingerprints; they must
// still parse and get content ids.
func TestParseOldReportWithoutFingerprints(t *testing.T) {
	old := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep"}},
	"results":[{"ruleId":"R1","message":{"text":"unsafe"},
	"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},
	"region":{"startLine":3,"snippet":{"text":"x := eval(input)"}}}}]}]}]}`)
	fs, err := Parse(old)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID == "" {
		t.Fatalf("old report did not yield an id: %+v", fs)
	}
}
