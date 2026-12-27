package proof

import "testing"

func TestGoModReplaceReportsEffectiveVersion(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		wantVer   string
		wantFound bool
	}{
		{
			name:      "unversioned replace to a version",
			content:   "require example.com/x v1.0.0\nreplace example.com/x => example.com/x v1.2.0\n",
			wantVer:   "v1.2.0",
			wantFound: true,
		},
		{
			name:      "versioned replace uses the replacement, not the replaced version",
			content:   "require example.com/x v1.0.0\nreplace example.com/x v1.0.0 => example.com/x v1.2.0\n",
			wantVer:   "v1.2.0",
			wantFound: true,
		},
		{
			name:      "block replace uses the replacement",
			content:   "require (\n\texample.com/x v1.0.0\n)\n\nreplace (\n\texample.com/x v1.0.0 => example.com/fork v1.3.0\n)\n",
			wantVer:   "v1.3.0",
			wantFound: true,
		},
		{
			name:      "local directory replacement has no effective version",
			content:   "require example.com/x v1.0.0\nreplace example.com/x => ../x\n",
			wantVer:   "",
			wantFound: false,
		},
		{
			name:      "plain require is unchanged",
			content:   "require example.com/x v1.0.0\n",
			wantVer:   "v1.0.0",
			wantFound: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, found, _ := manifestVersion([]byte(tc.content), "go.mod", "example.com/x")
			if got != tc.wantVer || found != tc.wantFound {
				t.Fatalf("manifestVersion = (%q, %v), want (%q, %v)", got, found, tc.wantVer, tc.wantFound)
			}
		})
	}
}
