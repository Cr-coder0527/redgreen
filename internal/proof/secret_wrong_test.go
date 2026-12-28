package proof

import (
	"context"
	"testing"
)

// A real-looking password that carries a placeholder word inside it is
// still a credential.
func TestLooksPlaceholderKeepsRealPasswords(t *testing.T) {
	for _, v := range []string{"$Tr0ngPass99", "Insert-Prod-2024", "Replace-Me-Prod7", "Sample-Vault-42x"} {
		if looksPlaceholder(v, false) {
			t.Errorf("%q wrongly flagged as placeholder", v)
		}
	}
}

func TestSecretRealPasswordConfirmed(t *testing.T) {
	for _, tt := range []struct {
		name, path, line string
	}{
		{"dollar-led password", "deploy.cfg", `password = "$Tr0ngPass99"`},
		{"insert word in password", "deploy.cfg", `password = "Insert-Prod-2024"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, tt.path, tt.line)
			f := leakFinding("gitleaks", "generic-api-key", tt.path, 1)
			res, err := secretOracle{}.Prove(context.Background(), dir, f)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			if res.Verdict != VerdictConfirmed {
				t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
			}
		})
	}
}

// Placeholder words still clear the values they describe.
func TestLooksPlaceholderStillClearsPlaceholders(t *testing.T) {
	for _, v := range []string{"your_api_key_here", "<INSERT_KEY>", "$TOKEN", "${DB_PASSWORD}", "%SECRET%", "changeme", "sample_secret_9"} {
		if !looksPlaceholder(v, false) {
			t.Errorf("%q not flagged as placeholder", v)
		}
	}
}
