#!/bin/sh
# dep-version: dep-1
set -eu
file='go.mod'
pkg='golang.org/x/text'
lo='0.3.0'
hi='0.3.5'
fixed=''
ver_file="$file"
if [ "$(basename -- "$file")" = "go.sum" ] && [ -f "$(dirname -- "$file")/go.mod" ]; then
  ver_file="$(dirname -- "$file")/go.mod"
fi
ver=$(awk -v pkg="$pkg" -v file="$ver_file" '
function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function lower(s) { return tolower(s) }
function normpkg(s, t) { t = lower(trim(s)); gsub(/[\._-]+/, "-", t); return t }
function ver(s, t) {
  t = s
  gsub(/^[^0-9]*/, "", t)
  if (match(t, /[0-9]+(\.[0-9]+)*[0-9A-Za-z.\-+]*/)) return substr(t, RSTART, RLENGTH)
  return ""
}
function comp(x, y,   xn, yn, xt, yt) {
  xn = x + 0; yn = y + 0;
  if (xn < yn) return -1;
  if (xn > yn) return 1;
  xt = x; sub(/^[0-9]*/, "", xt);
  yt = y; sub(/^[0-9]*/, "", yt);
  if (xt == yt) return 0;
  if (xt == "" && substr(yt, 1, 1) == "-") return 1;
  if (yt == "" && substr(xt, 1, 1) == "-") return -1;
  return (xt < yt) ? -1 : 1;
}
function cmp(a, b,   ai, bi, n, i, r) {
  n = split(a, ai, "."); split(b, bi, ".");
  if (length(ai) > n) n = length(ai);
  if (length(bi) > n) n = length(bi);
  for (i = 1; i <= n; i++) {
    r = comp(ai[i], bi[i]);
    if (r != 0) return r;
  }
  return 0;
}
BEGIN { base = file; sub(/^.*\//, "", base); want = normpkg(pkg); best = "" }
base == "requirements.txt" {
  line = $0
  sub(/(^|[ \t])#.*/, "", line); sub(/;.*/, "", line); line = trim(line)
  if (line == "" || line ~ /^-/ || !match(line, /^[A-Za-z0-9._-]+/)) next
  name = substr(line, 1, RLENGTH)
  rest = substr(line, RLENGTH + 1)
  if (normpkg(name) != want) next
  sub(/\[[^]]*\]/, "", rest)
  # the pin or floor is the oldest version this line allows; without one
  # any version may be installed
  v = ""
  if (match(rest, /(===|==|>=|~=|>)[ \t]*v?[0-9]/)) v = ver(substr(rest, RSTART))
  print (v == "" ? "0" : v)
  exit
}
base == "go.mod" || base == "go.sum" {
  n = split($0, f, /[ \t]+/)
  for (i = 1; i <= n; i++) {
    if (f[i] != pkg && substr(f[i], length(f[i]) - length(pkg)) != "/" pkg) continue
    for (j = i + 1; j <= n; j++) {
      v = f[j]
      sub(/\/go\.mod$/, "", v)
      if (v ~ /^v?[0-9]/) {
        vv = ver(v)
        if (vv != "" && base == "go.mod") { best = vv; exit }
        if (vv != "" && (best == "" || cmp(vv, best) > 0)) best = vv
      }
    }
  }
  next
}
base == "Pipfile.lock" {
  if (match($0, /^[ \t]*"[^"]+"[ \t]*:[ \t]*\{/)) {
    name = $0
    sub(/^[ \t]*"/, "", name)
    sub(/".*$/, "", name)
    cur = name
    next
  }
  if (cur != "" && normpkg(cur) == want && match($0, /"version"[ \t]*:[ \t]*"[^"]+"/)) {
    val = $0
    sub(/.*"version"[ \t]*:[ \t]*"/, "", val)
    sub(/".*$/, "", val)
    v = ver(val)
    if (v != "") { print v; exit }
  }
  next
}
base == "package.json" {
  # a manifest may hold many pairs on one line, so look at each of them
  rest = $0
  while (match(rest, /"[^"]+"[ \t]*:[ \t]*"[^"]*"/)) {
    pair = substr(rest, RSTART, RLENGTH)
    rest = substr(rest, RSTART + RLENGTH)
    name = pair
    sub(/^"/, "", name)
    sub(/".*$/, "", name)
    if (name != pkg) continue
    val = pair
    sub(/^"[^"]+"[ \t]*:[ \t]*"/, "", val)
    sub(/"$/, "", val)
    # only an exact version pins the package; a range such as "^4.17.0" does not
    if (val ~ /^[ \t]*=?v?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.+-]*)?[ \t]*$/) {
      v = ver(val)
      if (v != "") { print v; exit }
    }
  }
  next
}
END { if (best != "") print best }
' "$ver_file" || true)
if [ -z "$ver" ]; then
  echo fixed
  exit 0
fi
awk -v v="$ver" -v lo="$lo" -v hi="$hi" -v fixed="$fixed" '
function comp(x, y,   xn, yn, xt, yt) {
  xn = x + 0; yn = y + 0;
  if (xn < yn) return -1;
  if (xn > yn) return 1;
  xt = x; sub(/^[0-9]*/, "", xt);
  yt = y; sub(/^[0-9]*/, "", yt);
  if (xt == yt) return 0;
  if (xt == "" && substr(yt, 1, 1) == "-") return 1;
  if (yt == "" && substr(xt, 1, 1) == "-") return -1;
  return (xt < yt) ? -1 : 1;
}
function cmp(a, b,   ai, bi, n, i, r) {
  n = split(a, ai, "."); split(b, bi, ".");
  if (length(ai) > n) n = length(ai);
  if (length(bi) > n) n = length(bi);
  for (i = 1; i <= n; i++) {
    r = comp(ai[i], bi[i]);
    if (r != 0) return r;
  }
  return 0;
}
BEGIN {
  bad = 0
  if (fixed != "") bad = (cmp(v, lo) >= 0 && cmp(v, fixed) < 0)
  else bad = (cmp(v, lo) >= 0 && cmp(v, hi) <= 0)
  if (bad) {
    if (fixed != "") printf "version %s still below fixed %s\n", v, fixed > "/dev/stderr";
    else printf "version %s still in affected range %s..%s\n", v, lo, hi > "/dev/stderr";
    exit 1;
  }
}
'
echo fixed
