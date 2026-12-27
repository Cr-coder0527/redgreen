package sarif

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// fakeKey is joined from pieces so no literal secret sits in source.
var fakeKey = "q8Zt" + "Xw3LmVb" + "R7kePd2Yc"

func TestWriteNeverStoresSecretValue(t *testing.T) {
	f := finding.Finding{
		Tool:    "opengrep",
		RuleID:  "python.requests.client-setup",
		Message: `Hardcoded key "` + fakeKey + `" passed to client`,
		Location: finding.Location{
			Path:      "app/client.py",
			StartLine: 2,
		},
		Properties: map[string]string{
			"snippet": `client = Client(api_key="` + fakeKey + `")`,
		},
	}
	data, err := Write([]finding.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), fakeKey) {
		t.Fatalf("findings.sarif holds the secret value:\n%s", data)
	}
}

// A 0.5.1 report still holds the literal. Reading it must not carry the
// value into proofs, triage or reports.
func TestParseScrubsLegacySecretValue(t *testing.T) {
	legacy := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"opengrep"}},"results":[{
		"ruleId":"python.requests.client-setup",
		"message":{"text":"Hardcoded key passed to client"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/client.py"},"region":{"startLine":2}}}],
		"properties":{"snippet":"client = Client(api_key=\"` + fakeKey + `\")"}
	}]}]}`
	fs, err := Parse([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("parsed %d findings, want 1", len(fs))
	}
	if strings.Contains(fs[0].Properties["snippet"], fakeKey) {
		t.Fatalf("parsed snippet still holds the secret value: %q", fs[0].Properties["snippet"])
	}
	if !strings.Contains(fs[0].Properties["snippet"], `api_key="<redacted>"`) {
		t.Fatalf("snippet lost its construct: %q", fs[0].Properties["snippet"])
	}
}
