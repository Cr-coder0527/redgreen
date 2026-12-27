package triage

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
)

func TestRunMalformedTwiceRecordsBatchError(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: "nope"},
			{Text: "still nope"},
		},
	}

	res, err := Run(context.Background(), fa, sampleFindings(1), Options{BatchSize: 1, MaxCalls: 2})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("unparseable batch was dropped silently: errors = %v", res.Errors)
	}
}
