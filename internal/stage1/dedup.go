package stage1

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
)

// Fingerprint returns the id of a finding considered on its own. Ids are
// occurrence-aware across a list (see fingerprint.IDs), so a list should be
// given to fingerprint.IDs instead; this covers single-finding callers.
func Fingerprint(f finding.Finding) string {
	return fingerprint.IDs([]finding.Finding{f})[0]
}

// Dedup merges results that describe the same issue. Two findings are
// duplicates when any of these holds:
//
//   - rule, location and message match exactly (the same scanner twice);
//   - they are dependency findings for the same package and version that
//     name the same advisory, directly or through an alias the report
//     itself states (osv-scanner's "also known as" or trivy's CVE);
//   - they are secret findings at the same file and line from different
//     scanners, provided no scanner reports two secrets on that line;
//   - they are Dockerfile findings that the last USER is root at the same
//     line (trivy DS002, checkov CKV_DOCKER_8, the opengrep rule).
//
// Anything else stays separate: when the data does not link two results,
// both are kept. The survivor is the result the proof oracles read best,
// it keeps the highest severity, and Properties["tools"] lists every
// reporting tool when more than one saw the issue. An issue merged across
// scanners takes its id from its content alone, so the id does not depend
// on which scanner survived or on the order results arrived in.
func Dedup(fs []finding.Finding) []finding.Finding {
	uf := newUnionFind(len(fs))
	buckets := map[string][]int{}
	for i, f := range fs {
		for _, k := range linkKeys(f) {
			buckets[k] = append(buckets[k], i)
		}
	}
	for k, idx := range buckets {
		if len(idx) < 2 {
			continue
		}
		if strings.HasPrefix(k, kindSecret) && ambiguousSecretLine(fs, idx) {
			continue
		}
		for _, i := range idx[1:] {
			uf.union(idx[0], i)
		}
	}

	var roots []int
	groups := map[int][]int{}
	for i := range fs {
		r := uf.find(i)
		if _, ok := groups[r]; !ok {
			roots = append(roots, r)
		}
		groups[r] = append(groups[r], i)
	}

	out := make([]finding.Finding, 0, len(roots))
	identity := make([]finding.Finding, 0, len(roots))
	for _, r := range roots {
		f, id := mergeGroup(fs, groups[r])
		out = append(out, f)
		identity = append(identity, id)
	}
	ids := fingerprint.IDs(identity)
	for i := range out {
		out[i].ID = ids[i]
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.StartLine != b.Location.StartLine {
			return a.Location.StartLine < b.Location.StartLine
		}
		return a.RuleID < b.RuleID
	})
	return out
}

// ambiguousSecretLine reports whether a line's secret findings may name
// different secrets, in which case they are not merged. A snippet that shows
// two values is proof of that. Without snippets, one scanner reporting twice
// is the only sign, so a snippet that shows a single value for each finding
// settles it: the reports are one secret seen by overlapping rules.
func ambiguousSecretLine(fs []finding.Finding, idx []int) bool {
	if severalOnLine(fs, idx) {
		return true
	}
	return sameToolTwice(fs, idx) && !hasSnippet(fs, idx)
}

// severalOnLine reports whether a snippet shows more than one secret, in which
// case two scanners may each be reporting a different one.
func severalOnLine(fs []finding.Finding, idx []int) bool {
	for _, i := range idx {
		if strings.Count(scrub.Snippet(fs[i].Properties["snippet"]), scrub.Placeholder) > 1 {
			return true
		}
	}
	return false
}

// hasSnippet reports whether any finding in idx carries a code snippet.
func hasSnippet(fs []finding.Finding, idx []int) bool {
	for _, i := range idx {
		if fs[i].Properties["snippet"] != "" {
			return true
		}
	}
	return false
}

// Link key kinds. Keys of different kinds never collide, because each
// starts with its kind.
const (
	kindExact  = "exact\x00"
	kindDep    = "dep\x00"
	kindSecret = "secret\x00"
	kindRoot   = "root\x00"
)

// linkKeys returns the keys under which f may be the same issue as another
// finding. Two findings sharing any key are merged (see Dedup).
func linkKeys(f finding.Finding) []string {
	path := fingerprint.NormalizePath(f.Location.Path)
	msg := sha256.Sum256([]byte(f.Message))
	keys := []string{kindExact + strings.Join([]string{
		strings.ToLower(f.RuleID),
		path,
		strconv.Itoa(f.Location.StartLine),
		hex.EncodeToString(msg[:8]),
	}, "\x00")}
	if d, ok := parseDep(f); ok {
		for _, adv := range d.advisories {
			keys = append(keys, kindDep+strings.Join([]string{path, d.pkg + "@" + d.version, adv}, "\x00"))
		}
	}
	if f.Location.StartLine > 0 {
		if isSecret(f) {
			keys = append(keys, kindSecret+path+"\x00"+strconv.Itoa(f.Location.StartLine))
		}
		if isRootUser(f) {
			keys = append(keys, kindRoot+path+"\x00"+strconv.Itoa(f.Location.StartLine))
		}
	}
	return keys
}

// depInfo is the package and version a dependency finding names, with the
// advisory ids the finding itself states.
type depInfo struct {
	pkg, version string
	advisories   []string
}

var (
	depOSVRe     = regexp.MustCompile(`^Package '(.+)@([^@']+)' is vulnerable`)
	depTrivyRe   = regexp.MustCompile(`Package:\s*(\S+)\s+Installed Version:\s*(\S+)`)
	depTrivyAdv  = regexp.MustCompile(`Vulnerability\s+(\S+)`)
	depAliasRe   = regexp.MustCompile(`also known as '([^']+)'`)
	advisoryIDRe = regexp.MustCompile(`(?i)^(CVE|GHSA)-`)
	secretTypeRe = regexp.MustCompile(`Type:\s+Secret\b`)
)

func parseDep(f finding.Finding) (depInfo, bool) {
	var d depInfo
	if m := depOSVRe.FindStringSubmatch(f.Message); m != nil {
		d.pkg, d.version = m[1], m[2]
		d.advisories = advisoryIDs(f.RuleID)
		for _, a := range depAliasRe.FindAllStringSubmatch(f.Message, -1) {
			d.advisories = append(d.advisories, advisoryIDs(a[1])...)
		}
	} else if m := depTrivyRe.FindStringSubmatch(f.Message); m != nil {
		d.pkg, d.version = m[1], m[2]
		d.advisories = advisoryIDs(f.RuleID)
		for _, a := range depTrivyAdv.FindAllStringSubmatch(f.Message, -1) {
			d.advisories = append(d.advisories, advisoryIDs(a[1])...)
		}
	} else {
		return depInfo{}, false
	}
	d.advisories = uniqueSorted(d.advisories)
	if d.pkg == "" || d.version == "" || len(d.advisories) == 0 {
		return depInfo{}, false
	}
	return d, true
}

// advisoryIDs returns s upper-cased when it is a CVE or GHSA id.
func advisoryIDs(s string) []string {
	if advisoryIDRe.MatchString(s) {
		return []string{strings.ToUpper(s)}
	}
	return nil
}

func isSecret(f finding.Finding) bool {
	switch f.Tool {
	case "gitleaks":
		return true
	case "opengrep":
		return strings.Contains(strings.ToLower(f.RuleID), "secrets.")
	case "trivy":
		return secretTypeRe.MatchString(f.Message)
	}
	return false
}

// isRootUser reports the rules that say the last USER of a Dockerfile is
// root. The missing-user rules (CKV_DOCKER_3) say no USER exists and are
// a different issue.
func isRootUser(f finding.Finding) bool {
	base := f.Location.Path
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if base != "Dockerfile" && !strings.HasPrefix(base, "Dockerfile.") {
		return false
	}
	return f.RuleID == "DS002" || f.RuleID == "CKV_DOCKER_8" ||
		strings.HasSuffix(f.RuleID, "last-user-is-root")
}

func sameToolTwice(fs []finding.Finding, idx []int) bool {
	seen := map[string]bool{}
	for _, i := range idx {
		if seen[fs[i].Tool] {
			return true
		}
		seen[fs[i].Tool] = true
	}
	return false
}

// mergeGroup returns the survivor of one group of duplicates and the
// finding its id is derived from.
func mergeGroup(fs []finding.Finding, idx []int) (finding.Finding, finding.Finding) {
	if len(idx) == 1 {
		f := fs[idx[0]]
		if _, ok := parseDep(f); ok {
			return f, canonical(kindDep, []finding.Finding{f}, f)
		}
		return f, f
	}
	members := make([]finding.Finding, 0, len(idx))
	for _, i := range idx {
		m := fs[i]
		m.Location.Path = fingerprint.NormalizePath(m.Location.Path)
		members = append(members, m)
	}
	sort.SliceStable(members, func(i, j int) bool {
		a, b := members[i], members[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Location.StartLine < b.Location.StartLine
	})

	kind := groupKind(members)
	best := 0
	for i := range members {
		if proofRank(kind, members[i].Tool) > proofRank(kind, members[best].Tool) {
			best = i
		}
	}
	surv := members[best]

	tools := []string{}
	seen := map[string]bool{}
	sev := surv.Severity
	for _, m := range members {
		if !seen[m.Tool] {
			seen[m.Tool] = true
			tools = append(tools, m.Tool)
		}
		if severityRank(m.Severity) > severityRank(sev) {
			sev = m.Severity
		}
	}
	sort.Strings(tools)

	out := surv
	out.Severity = sev
	out.Properties = mergeProps(surv, members, best)
	if len(tools) > 1 {
		if out.Properties == nil {
			out.Properties = map[string]string{}
		}
		out.Properties["tools"] = strings.Join(tools, ",")
	}

	identity := out
	// a dependency issue is named by package and advisory, so it keeps one id
	// whichever scanners happened to report it
	if kind == kindDep || (kind != "" && len(tools) > 1) {
		identity = canonical(kind, members, surv)
	}
	return out, identity
}

// groupKind names the kind of duplicate group, or "" for one that only
// matched exactly.
func groupKind(members []finding.Finding) string {
	for _, m := range members {
		if _, ok := parseDep(m); ok {
			return kindDep
		}
	}
	for _, m := range members {
		if isSecret(m) && m.Location.StartLine > 0 {
			return kindSecret
		}
	}
	for _, m := range members {
		if isRootUser(m) && m.Location.StartLine > 0 {
			return kindRoot
		}
	}
	return ""
}

// proofRank orders survivors: the one whose message and rule the proof
// oracles read best wins. osv-scanner carries fixed versions as a property
// and a parseable message; gitleaks names its rule with a value shape.
func proofRank(kind, tool string) int {
	switch kind {
	case kindDep:
		return map[string]int{"osv-scanner": 2, "trivy": 1}[tool]
	case kindSecret:
		return map[string]int{"gitleaks": 3, "opengrep": 2, "trivy": 1}[tool]
	}
	return 0
}

// canonical is the content a merged group takes its id from. It is built
// from what the group agrees on, never from the survivor's own wording,
// so every scanner that reports the issue yields the same id.
func canonical(kind string, members []finding.Finding, surv finding.Finding) finding.Finding {
	loc := surv.Location
	switch kind {
	case kindDep:
		var d depInfo
		var advs []string
		for _, m := range members {
			if dm, ok := parseDep(m); ok {
				if d.pkg == "" {
					d = dm
				}
				advs = append(advs, dm.advisories...)
			}
		}
		adv := uniqueSorted(advs)[0]
		return finding.Finding{
			RuleID:   adv,
			Message:  fmt.Sprintf("Package '%s@%s' is vulnerable to '%s'", d.pkg, d.version, adv),
			Location: loc,
		}
	case kindSecret:
		return finding.Finding{RuleID: "redgreen.secret", Message: "secret", Location: loc}
	}
	return finding.Finding{RuleID: "redgreen.dockerfile-root", Message: "last user is root", Location: loc}
}

// mergeProps takes the survivor's properties first, then fills keys it
// lacks from the other members in order. "tools" is set by the caller.
func mergeProps(surv finding.Finding, members []finding.Finding, best int) map[string]string {
	out := map[string]string{}
	add := func(m map[string]string) {
		for k, v := range m {
			if k == "tools" {
				continue
			}
			if _, ok := out[k]; !ok {
				out[k] = v
			}
		}
	}
	add(surv.Properties)
	for i, m := range members {
		if i != best {
			add(m.Properties)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// normalizePath strips the path prefixes scanners disagree on so the
// same file dedups across tools (/src/x, ./x and x are one location).
func normalizePath(p string) string {
	return fingerprint.NormalizePath(p)
}

// unionFind groups finding indices that are one issue.
type unionFind struct{ parent []int }

func newUnionFind(n int) *unionFind {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	return &unionFind{parent: p}
}

func (u *unionFind) find(i int) int {
	for u.parent[i] != i {
		u.parent[i] = u.parent[u.parent[i]]
		i = u.parent[i]
	}
	return i
}

// union joins the groups of a and b. The lower index becomes the root, so
// the grouping does not depend on the order the unions are made in.
func (u *unionFind) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra == rb {
		return
	}
	if ra < rb {
		u.parent[rb] = ra
	} else {
		u.parent[ra] = rb
	}
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 4
	case finding.SeverityHigh:
		return 3
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 1
	}
	return 0
}
