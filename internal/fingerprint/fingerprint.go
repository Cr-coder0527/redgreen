// Package fingerprint derives the stable id of a finding from its content
// instead of its position, so an id survives edits elsewhere in a file.
//
// The id is a hash of a key built from three parts:
//
//   - the lower-cased rule id,
//   - the normalised path,
//   - the flagged code: the scanner's region snippet, with whitespace
//     collapsed and blank lines dropped. A dependency finding without a
//     snippet uses its package@version from the message. Any other finding
//     without a snippet uses its scrubbed message.
//
// Findings that share a key in one list are told apart by an occurrence
// index, counted in start-line order, so two identical constructs in one
// file keep distinct ids. Inserting lines above both leaves the ids as they
// were; inserting a new identical construct above them shifts the index.
//
// Excluded on purpose: the tool (so one issue seen by two scanners keeps one
// id once deduplicated) and the start line (the thing that moves). Text is
// scrubbed before hashing, so no credential value and no guessable hash of
// one reaches an id. Changing the flagged code, the rule, the path or the
// package version yields a new id, because it is a different issue.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
)

// Version names the key scheme. It is written into SARIF partial
// fingerprints as the key "redgreen/<Version>"; bump it if the key changes.
const Version = "v1"

// pkgRe reads the package and version a dependency finding names.
var pkgRe = regexp.MustCompile(`^Package '(.+)@([^@']+)'`)

// IDs returns the id of every finding in fs, in the same order. The result
// depends only on the content of the findings, not on their order in fs, so
// a rescan that reports the same issues yields the same ids.
func IDs(fs []finding.Finding) []string {
	keys := make([]string, len(fs))
	order := make([]int, len(fs))
	for i, f := range fs {
		keys[i] = key(f)
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		i, j := order[a], order[b]
		if keys[i] != keys[j] {
			return keys[i] < keys[j]
		}
		return fs[i].Location.StartLine < fs[j].Location.StartLine
	})
	ids := make([]string, len(fs))
	occ := map[string]int{}
	for _, i := range order {
		n := occ[keys[i]]
		occ[keys[i]]++
		ids[i] = hash(keys[i], n)
	}
	return ids
}

// key is the content identity of f. Fields are separated by NUL bytes,
// which no path, rule id or scrubbed text carries.
func key(f finding.Finding) string {
	return strings.Join([]string{
		strings.ToLower(f.RuleID),
		NormalizePath(f.Location.Path),
		content(f),
	}, "\x00")
}

func content(f finding.Finding) string {
	if code := codeLines(scrub.Snippet(f.Properties["snippet"])); code != "" {
		return "code\x01" + code
	}
	if m := pkgRe.FindStringSubmatch(f.Message); m != nil {
		return "pkg\x01" + m[1] + "@" + m[2]
	}
	return "msg\x01" + collapse(scrub.Message(f.Message))
}

// codeLines keeps the non-blank lines of s, each with its whitespace
// collapsed, so indentation and spacing changes do not move the id.
func codeLines(s string) string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if l := strings.Join(strings.Fields(ln), " "); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func hash(key string, occurrence int) string {
	sum := sha256.Sum256([]byte(Version + "\x00" + key + "\x00" + strconv.Itoa(occurrence)))
	return hex.EncodeToString(sum[:16])
}

// NormalizePath strips the path prefixes scanners disagree on so the same
// file gets one identity (/src/x, ./x, file://x and x are one location).
func NormalizePath(p string) string {
	p = strings.TrimPrefix(p, "file://")
	p = strings.TrimPrefix(p, "/src/")
	return strings.TrimPrefix(p, "./")
}
