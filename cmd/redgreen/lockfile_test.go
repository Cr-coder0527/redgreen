package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestUnlockedManifests(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deps := `{"dependencies":{"lodash":"4.17.20"}}`
	write("web/package.json", deps)
	write("api/package.json", `{"devDependencies":{"mocha":"^10.0.0"}}`)
	write("locked/package.json", deps)
	write("locked/yarn.lock", "")
	write("locked/member/package.json", deps)
	write("empty/package.json", `{"name":"empty"}`)
	write("web/node_modules/x/package.json", deps)

	want := []string{"api/package.json", "web/package.json"}
	if got := unlockedManifests(dir); !reflect.DeepEqual(got, want) {
		t.Fatalf("unlockedManifests = %v, want %v", got, want)
	}
}
