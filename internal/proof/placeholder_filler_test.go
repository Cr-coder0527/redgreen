package proof

import "testing"

func TestFillerWordsAloneAreNotPlaceholders(t *testing.T) {
	for _, v := range []string{"Secret2024", "token1234", "password99", "myapikey"} {
		if looksPlaceholder(v, false) {
			t.Errorf("%q was taken for a placeholder", v)
		}
	}
	for _, v := range []string{"your_api_key_here", "changeme", "$TOKEN"} {
		if !looksPlaceholder(v, false) {
			t.Errorf("%q was not taken for a placeholder", v)
		}
	}
}
