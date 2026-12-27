package main

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestCountByStatusIgnoresProofOnlyConfirmations(t *testing.T) {
	c := countByStatus([]finding.Finding{{Status: finding.StatusConfirmed}})
	if c.triaged != 0 || c.untriaged != 1 {
		t.Fatalf("triaged=%d untriaged=%d, want 0 and 1", c.triaged, c.untriaged)
	}
}
