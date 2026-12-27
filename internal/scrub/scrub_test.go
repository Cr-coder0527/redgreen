package scrub

import (
	"strings"
	"testing"
)

// Fake credentials are joined from pieces so no literal secret sits in
// the source tree.
var (
	fakeAWS     = "AKIA" + "IOSFODNN7" + "EXAMPLE"
	fakeGHPAT   = "ghp_" + "9xK2mQ7vLp4RtZ8wYc3HnB6dFg1JsE0aUi5o"
	fakeAPIVal  = "q8Zt" + "Xw3LmVb" + "R7kePd2Yc"
	fakeJWT     = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "SflKxwRJSMeKKF2QT4fw"
	fakeDBPass  = "hunter" + "2" + "Swordfish9"
	fakeBareTok = "Zk4" + "Pq8Rw2Lm" + "Vb7Nx3Ty9Hc" + "Jd5Fs1"
)

func TestTextRemovesLabelledValues(t *testing.T) {
	cases := map[string]string{
		`password = "` + fakeDBPass + `"`:      `password = "` + Placeholder + `"`,
		`api_key: '` + fakeAPIVal + `'`:        `api_key: '` + Placeholder + `'`,
		`"token": "` + fakeAPIVal + `"`:        `"token": "` + Placeholder + `"`,
		`client_secret=` + fakeAPIVal:          `client_secret=` + Placeholder,
		`postgres://app:` + fakeDBPass + `@db`: `postgres://app:` + Placeholder + `@db`,
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextRemovesVendorShapes(t *testing.T) {
	for _, secret := range []string{fakeAWS, fakeGHPAT, fakeJWT} {
		in := "found " + secret + " in config"
		got := Text(in)
		if strings.Contains(got, secret) {
			t.Errorf("Text kept vendor token %q: %q", secret, got)
		}
	}
}

func TestSnippetRemovesBareHighEntropyToken(t *testing.T) {
	in := `const blob = "` + fakeBareTok + `"`
	got := Snippet(in)
	if strings.Contains(got, fakeBareTok) {
		t.Fatalf("Snippet kept bare token: %q", got)
	}
}

func TestSnippetKeepsCodeAndIdentifiers(t *testing.T) {
	for _, in := range []string{
		`client = Client(timeout=30)`,
		`fmt.Sprintf("%s", userName)`,
		`os.environ["API_KEY"]`,
		`some_long_identifier_name_here`,
	} {
		if got := Snippet(in); got != in {
			t.Errorf("Snippet(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestMessageKeepsDependencyPackage(t *testing.T) {
	in := "Package 'github.com/aws/aws-sdk-go-v2/service/s3@v1.2.3' is vulnerable"
	if got := Message(in); got != in {
		t.Fatalf("Message changed a dependency message: %q", got)
	}
}

func TestTextIsIdempotent(t *testing.T) {
	in := `password = "` + fakeDBPass + `" and ` + fakeAWS
	once := Snippet(in)
	if twice := Snippet(once); twice != once {
		t.Fatalf("second pass changed output: %q -> %q", once, twice)
	}
}

func TestEmptyStaysEmpty(t *testing.T) {
	if Text("") != "" || Snippet("") != "" || Message("") != "" {
		t.Fatal("empty input must stay empty")
	}
}
