package stage1

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func osvDep(rule, msg string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Tool:       "osv-scanner",
		RuleID:     rule,
		Message:    msg,
		Severity:   sev,
		Location:   finding.Location{Path: "package-lock.json"},
		Properties: map[string]string{"fixedVersions": "0.2.1, 1.2.3"},
	}
}

func trivyDep(rule, pkg, ver string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Tool:     "trivy",
		RuleID:   rule,
		Message:  fmt.Sprintf("Package: %s\nInstalled Version: %s\nVulnerability %s\nSeverity: MEDIUM\nFixed Version: 0.2.1, 1.2.3", pkg, ver, rule),
		Severity: sev,
		Location: finding.Location{Path: "package-lock.json", StartLine: 16},
	}
}

func secretFinding(tool, rule, path string, line int, msg string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Tool:     tool,
		RuleID:   rule,
		Message:  msg,
		Severity: sev,
		Location: finding.Location{Path: path, StartLine: line},
	}
}

// signature describes a deduplicated result without its position in the
// output, so two runs can be compared regardless of input order.
func signature(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, strings.Join([]string{
			f.ID, f.Tool, f.RuleID, string(f.Severity), f.Properties["tools"],
			f.Location.Path, fmt.Sprint(f.Location.StartLine),
		}, "|"))
	}
	sort.Strings(out)
	return out
}

// checkOrderFree runs Dedup over every permutation of in and requires the
// same signature each time, so neither the survivor nor the id depends on
// the order scanners reported in.
func checkOrderFree(t *testing.T, in []finding.Finding) []finding.Finding {
	t.Helper()
	want := signature(Dedup(in))
	perm := make([]finding.Finding, len(in))
	var rec func(k int, used []bool)
	rec = func(k int, used []bool) {
		if k == len(in) {
			got := signature(Dedup(perm))
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("order changes result:\n got %v\nwant %v", got, want)
			}
			return
		}
		for i := range in {
			if used[i] {
				continue
			}
			used[i] = true
			perm[k] = in[i]
			rec(k+1, used)
			used[i] = false
		}
	}
	rec(0, make([]bool, len(in)))
	return Dedup(in)
}

func TestDedupCrossScanner(t *testing.T) {
	const minimistMsg = "Package 'minimist@1.2.0' is vulnerable to 'CVE-2020-7598' (also known as 'GHSA-vh95-rmgr-6w4m')."
	tests := []struct {
		name  string
		in    []finding.Finding
		count int
		check func(t *testing.T, out []finding.Finding)
	}{
		{
			name: "osv and trivy report one package advisory",
			in: []finding.Finding{
				osvDep("CVE-2020-7598", minimistMsg, finding.SeverityMedium),
				trivyDep("CVE-2020-7598", "minimist", "1.2.0", finding.SeverityHigh),
			},
			count: 1,
			check: func(t *testing.T, out []finding.Finding) {
				f := out[0]
				if f.Tool != "osv-scanner" {
					t.Errorf("survivor tool = %q, want osv-scanner (proof reads its message)", f.Tool)
				}
				if f.Severity != finding.SeverityHigh {
					t.Errorf("severity = %q, want high", f.Severity)
				}
				if f.Properties["tools"] != "osv-scanner,trivy" {
					t.Errorf("tools = %q", f.Properties["tools"])
				}
				if f.Properties["fixedVersions"] == "" {
					t.Errorf("fixedVersions lost in merge: %v", f.Properties)
				}
			},
		},
		{
			name: "advisory alias linked by the osv message",
			in: []finding.Finding{
				osvDep("GHSA-vh95-rmgr-6w4m", "Package 'minimist@1.2.0' is vulnerable to 'GHSA-vh95-rmgr-6w4m' (also known as 'CVE-2020-7598').", finding.SeverityMedium),
				trivyDep("CVE-2020-7598", "minimist", "1.2.0", finding.SeverityMedium),
			},
			count: 1,
		},
		{
			name: "different installed version stays separate",
			in: []finding.Finding{
				osvDep("CVE-2020-7598", minimistMsg, finding.SeverityMedium),
				trivyDep("CVE-2020-7598", "minimist", "1.2.1", finding.SeverityMedium),
			},
			count: 2,
		},
		{
			name: "different advisory on the same package stays separate",
			in: []finding.Finding{
				osvDep("CVE-2020-7598", minimistMsg, finding.SeverityMedium),
				trivyDep("CVE-2021-44906", "minimist", "1.2.0", finding.SeverityMedium),
			},
			count: 2,
		},
		{
			name: "advisory not linked by the data stays separate",
			in: []finding.Finding{
				osvDep("GHSA-vh95-rmgr-6w4m", "Package 'minimist@1.2.0' is vulnerable to 'GHSA-vh95-rmgr-6w4m'.", finding.SeverityMedium),
				trivyDep("CVE-2020-7598", "minimist", "1.2.0", finding.SeverityMedium),
			},
			count: 2,
		},
		{
			name: "secret at one line from three scanners",
			in: []finding.Finding{
				secretFinding("gitleaks", "aws-access-token", "lib/config.ts", 3, "aws-access-token has detected secret for file /src/lib/config.ts.", finding.SeverityHigh),
				secretFinding("opengrep", "generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value", "lib/config.ts", 3, "AWS Access Key ID Value detected.", finding.SeverityMedium),
				secretFinding("trivy", "aws-access-key-id", "lib/config.ts", 3, "Artifact: lib/config.ts Type:  Secret AWS Access Key ID Severity: CRITICAL", finding.SeverityCritical),
				secretFinding("gitleaks", "generic-api-key", "lib/config.ts", 4, "generic-api-key has detected secret for file /src/lib/config.ts.", finding.SeverityHigh),
			},
			count: 2,
			check: func(t *testing.T, out []finding.Finding) {
				for _, f := range out {
					if f.RuleID == "aws-access-token" {
						if f.Tool != "gitleaks" {
							t.Errorf("survivor tool = %q, want gitleaks (its rule has a value shape)", f.Tool)
						}
						if f.Severity != finding.SeverityCritical {
							t.Errorf("severity = %q, want critical", f.Severity)
						}
						if f.Properties["tools"] != "gitleaks,opengrep,trivy" {
							t.Errorf("tools = %q", f.Properties["tools"])
						}
					}
				}
			},
		},
		{
			name: "two gitleaks secrets on one line are not merged",
			in: []finding.Finding{
				secretFinding("gitleaks", "aws-access-token", "lib/config.ts", 3, "m1", finding.SeverityHigh),
				secretFinding("gitleaks", "aws-secret-key", "lib/config.ts", 3, "m2", finding.SeverityHigh),
				secretFinding("opengrep", "rules.redgreen.secrets.hardcoded-credential", "lib/config.ts", 3, "m3", finding.SeverityHigh),
			},
			count: 3,
		},
		{
			name: "secrets on different lines stay separate",
			in: []finding.Finding{
				secretFinding("gitleaks", "aws-access-token", "lib/config.ts", 3, "m1", finding.SeverityHigh),
				secretFinding("opengrep", "rules.redgreen.secrets.hardcoded-credential", "lib/config.ts", 10, "m2", finding.SeverityHigh),
			},
			count: 2,
		},
		{
			name: "dockerfile root user from three scanners",
			in: []finding.Finding{
				{Tool: "trivy", RuleID: "DS002", Message: "Artifact: Dockerfile Type: dockerfile Vulnerability DS002 Severity: HIGH", Severity: finding.SeverityHigh, Location: finding.Location{Path: "Dockerfile", StartLine: 5}},
				{Tool: "opengrep", RuleID: "dockerfile.security.last-user-is-root.last-user-is-root", Message: "The last user in the container is 'root'.", Severity: finding.SeverityMedium, Location: finding.Location{Path: "Dockerfile", StartLine: 5}},
				{Tool: "checkov", RuleID: "CKV_DOCKER_8", Message: "Ensure the last USER is not root", Severity: finding.SeverityLow, Location: finding.Location{Path: "Dockerfile", StartLine: 5}},
			},
			count: 1,
		},
		{
			name: "missing user rule is not the root user rule",
			in: []finding.Finding{
				{Tool: "trivy", RuleID: "DS002", Message: "root user", Severity: finding.SeverityHigh, Location: finding.Location{Path: "Dockerfile", StartLine: 5}},
				{Tool: "checkov", RuleID: "CKV_DOCKER_3", Message: "Ensure that a user for the container has been created", Severity: finding.SeverityLow, Location: finding.Location{Path: "Dockerfile", StartLine: 5}},
			},
			count: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := checkOrderFree(t, tt.in)
			if len(out) != tt.count {
				t.Fatalf("got %d findings, want %d: %+v", len(out), tt.count, out)
			}
			for _, f := range out {
				if f.ID == "" {
					t.Errorf("finding without id: %+v", f)
				}
			}
			if tt.check != nil {
				tt.check(t, out)
			}
		})
	}
}

func TestDedupMergedIDMatchesAcrossSources(t *testing.T) {
	// the id of a merged dependency finding is the same whichever scanner
	// survives, and it is the id a single osv finding for the issue gets
	a := osvDep("CVE-2020-7598", "Package 'minimist@1.2.0' is vulnerable to 'CVE-2020-7598' (also known as 'GHSA-vh95-rmgr-6w4m').", finding.SeverityMedium)
	b := trivyDep("CVE-2020-7598", "minimist", "1.2.0", finding.SeverityMedium)
	merged := Dedup([]finding.Finding{a, b})
	single := Dedup([]finding.Finding{a})
	if len(merged) != 1 || len(single) != 1 {
		t.Fatalf("merged %d, single %d", len(merged), len(single))
	}
	if merged[0].ID != single[0].ID {
		t.Errorf("merged id %s differs from single osv id %s", merged[0].ID, single[0].ID)
	}
}
