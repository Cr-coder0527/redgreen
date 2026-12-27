package stage1

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
)

// Fingerprint returns the id of a finding considered on its own. Ids are
// occurrence-aware across a list (see fingerprint.IDs), so a list should be
// given to fingerprint.IDs instead; this covers single-finding callers.
func Fingerprint(f finding.Finding) string {
	return fingerprint.IDs([]finding.Finding{f})[0]
}

// Dedup merges results that describe the same issue. Two findings are
// duplicates when rule, location and message match — the tool is left
// out so reports from different scanners converge. The surviving
// finding keeps the highest severity and records every reporting tool
// in Properties["tools"] when more than one saw it.
func Dedup(fs []finding.Finding) []finding.Finding {
	idx := map[string]int{}
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		k := dedupKey(f)
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, f)
			continue
		}
		cur := &out[i]
		if severityRank(f.Severity) > severityRank(cur.Severity) {
			cur.Severity = f.Severity
		}
		cur.Properties = mergeProps(cur.Properties, f.Properties,
			strings.Join(append(toolsSeen(*cur), f.Tool), ","))
	}
	ids := fingerprint.IDs(out)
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

func dedupKey(f finding.Finding) string {
	msg := sha256.Sum256([]byte(f.Message))
	return strings.Join([]string{
		strings.ToLower(f.RuleID),
		fingerprint.NormalizePath(f.Location.Path),
		strconv.Itoa(f.Location.StartLine),
		hex.EncodeToString(msg[:8]),
	}, "\x00")
}

// normalizePath strips the path prefixes scanners disagree on so the
// same file dedups across tools (/src/x, ./x and x are one location).
func normalizePath(p string) string {
	return fingerprint.NormalizePath(p)
}

func toolsSeen(f finding.Finding) []string {
	seen := []string{f.Tool}
	if s := f.Properties["tools"]; s != "" {
		seen = append(seen, strings.Split(s, ",")...)
	}
	return dedupStrings(seen)
}

func mergeProps(a, b map[string]string, tools string) map[string]string {
	out := map[string]string{}
	// only note the reporters when the issue is genuinely cross-tool
	if strings.Contains(tools, ",") {
		out["tools"] = tools
	}
	for _, m := range []map[string]string{a, b} {
		for k, v := range m {
			if k == "tools" {
				continue
			}
			if _, ok := out[k]; !ok {
				out[k] = v
			}
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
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
