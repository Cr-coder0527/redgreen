package scrub

import (
	"strings"
	"testing"
)

func TestTextRemovesSlackWebhook(t *testing.T) {
	path := strings.Repeat("T0000000/", 3)
	url := "hooks.slack" + ".com/services/" + path
	for _, in := range []string{url, "https://" + url, `post to "https://` + url + `"`} {
		if got := Text(in); strings.Contains(got, path) {
			t.Errorf("webhook kept in %q", got)
		}
	}
}
