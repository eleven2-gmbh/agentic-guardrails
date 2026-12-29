#!/bin/bash
# /patch-check: read-only scan of the active projects. Installs and changes nothing.
# Usage: bash patch-scan.sh <output file>  (e.g. in the Claude session scratchpad, never inside a repo)

OUT="${1:?usage: patch-scan.sh <output file>}"
# Projects and their root come from patch_scan in policy.json (the checkout's, else the
# installed one), so the list is configuration and not part of the script.
HERE="$(cd "$(dirname "$0")" && pwd)"
POLICY="$HERE/../policy.json"
[ -f "$POLICY" ] || POLICY="/Library/Application Support/ClaudeCode/policy.json"
read_policy() { /usr/bin/python3 -I -c '
import json, os, sys
p = json.load(open(sys.argv[1], encoding="utf-8")).get("patch_scan") or {}
if sys.argv[2] == "root":
    print(os.path.expanduser(p.get("root", "~")))
else:
    for x in p.get("projects", []):
        print(x)
' "$POLICY" "$1"; }
D="$(read_policy root)" || { echo "policy.json not readable: $POLICY" >&2; exit 1; }
PROJECTS="$(read_policy projects)"
[ -n "$PROJECTS" ] || { echo "no projects in patch_scan.projects ($POLICY)" >&2; exit 1; }

# Go (osv-scanner) and pip check certificates through the macOS trust service, which the
# Claude Code sandbox blocks (x509: OSStatus -26276). A CA file avoids it; npm, Composer and
# pip-audit bring their own and are not affected.
[ -z "${SSL_CERT_FILE:-}" ] && [ -f /etc/ssl/cert.pem ] && export SSL_CERT_FILE=/etc/ssl/cert.pem

# A tool that could not reach its database prints an empty or partial result. Every output is
# checked for network and TLS errors; those steps are listed at the end and the exit code is 2.
FAILS="$OUT.failed"   # next to the output: writable wherever the output is (mktemp is not, in the sandbox)
: > "$FAILS" || exit 1
trap 'rm -f "$FAILS"' EXIT
NETERR='failed to verify certificate|OSStatus -|SSLCertVerificationError|CERTIFICATE_VERIFY_FAILED|Could not fetch URL|max retries exceeded|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|getaddrinfo|request to https?://[^ ]* failed|curl error|Failed to download|network error'
# run <label> <head|tail> <lines> <command...>: print the trimmed output, note network errors
run() {
  local label=$1 cut=$2 n=$3 out; shift 3
  out=$("$@" 2>&1)
  printf '%s\n' "$out" | "$cut" -n "$n"
  if printf '%s\n' "$out" | grep -Eq "$NETERR"; then
    echo "!! $label: network or TLS error, this result is NOT valid"
    echo "$p: $label" >> "$FAILS"
  fi
}
# missing tool: say so instead of printing nothing
need() { command -v "$1" >/dev/null 2>&1 && return 0; echo "!! $1 not installed, step skipped"; echo "$p: $1 not installed" >> "$FAILS"; return 1; }

# composer audit prints a table of about ten lines per advisory, too long to trim safely: one line
# per advisory instead, grouped by package. Anything that is not the expected JSON is passed on.
composer_audit() {
  composer audit --locked --no-plugins --no-scripts --no-interaction --format=json | /usr/bin/python3 -I -c '
import json, sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
    adv = d["advisories"] or {}
    lock = json.load(open("composer.lock", encoding="utf-8"))
    ver = {p["name"]: p["version"] for k in ("packages", "packages-dev") for p in lock.get(k) or []}
    rows = {n: list(a.values()) if isinstance(a, dict) else a for n, a in adv.items()}
    count = {}
    for a in rows.values():
        for x in a:
            s = x.get("severity") or "unknown"
            count[s] = count.get(s, 0) + 1
    order = ["critical", "high", "medium", "low", "unknown"]
    out = ["%d advisories in %d packages (%s)" % (sum(count.values()), len(rows),
           ", ".join("%d %s" % (count[s], s) for s in order if s in count) or "none")]
    for n, a in sorted(rows.items()):
        out.append("%s %s: %d" % (n, ver.get(n, "?"), len(a)))
        for x in sorted(a, key=lambda x: order.index(x.get("severity") or "unknown")):
            out.append("  %-8s %s | %s | affected %s" % (x.get("severity") or "unknown",
                       x.get("cve") or x.get("advisoryId"), x.get("title"), x.get("affectedVersions")))
    for n, r in sorted((d.get("abandoned") or {}).items()):
        out.append("abandoned: %s (replacement: %s)" % (n, r or "none"))
    if d.get("unreachable-repositories"):
        out.append("network error, unreachable: %s" % d["unreachable-repositories"])
    print("\n".join(out))
except Exception as e:
    print(raw)
    print("network error or unexpected composer output: %r" % e)
'
}

# Find files without descending into dependency or VCS folders
ffind() { find "$1" \( -name node_modules -o -name vendor -o -name .git -o -name .venv -o -name venv \) -prune -o -name "$2" -type f -print 2>/dev/null; }

{
echo "# patch-scan $(date '+%F %T')"
for p in $PROJECTS; do
  r="$D/$p"
  echo
  echo "################ $p"
  [ -d "$r" ] || { echo "!! folder missing"; continue; }
  cd "$r" || continue

  echo "== runtime constraints"
  for f in .nvmrc .node-version .python-version .tool-versions; do
    ffind . "$f" | while read -r x; do echo "$x: $(head -1 "$x")"; done
  done
  ffind . composer.json | while read -r x; do echo "$x php: $(grep -o '"php" *: *"[^"]*"' "$x" | head -1)"; done
  ffind . package.json | while read -r x; do e=$(grep -A2 '"engines"' "$x" | tr -d '\n '); [ -n "$e" ] && echo "$x $e"; done
  ffind . Dockerfile | while read -r x; do grep -iH '^FROM' "$x"; done

  echo "== osv-scanner"
  need osv-scanner && run osv-scanner tail 120 osv-scanner scan source -r .

  ffind . package-lock.json | while read -r x; do
    dd=$(dirname "$x"); echo "== npm audit --omit=dev ($dd)"
    (cd "$dd" && run "npm audit $dd" tail 60 command npm audit --omit=dev)
    echo "== npm outdated ($dd)"
    (cd "$dd" && run "npm outdated $dd" head 60 command npm outdated)
  done

  ffind . pnpm-lock.yaml | while read -r x; do
    dd=$(dirname "$x"); echo "== pnpm audit --prod ($dd)"
    need pnpm || continue
    (cd "$dd" && run "pnpm audit $dd" tail 60 pnpm audit --prod)
    echo "== pnpm outdated ($dd)"
    (cd "$dd" && run "pnpm outdated $dd" head 60 pnpm outdated)
  done

  ffind . composer.lock | while read -r x; do
    dd=$(dirname "$x"); echo "== composer audit ($dd)"
    (cd "$dd" && run "composer audit $dd" head 2000 composer_audit)
    echo "== composer outdated --direct ($dd)"
    (cd "$dd" && run "composer outdated $dd" head 60 composer outdated --direct --locked --no-plugins --no-scripts --no-interaction)
  done

  find . -maxdepth 4 -name node_modules -prune -o -name pyvenv.cfg -type f -print 2>/dev/null | while read -r x; do
    v=$(dirname "$x"); echo "== venv $v: $("$v/bin/python" -V 2>&1)"
    echo "-- pip-audit"
    need pip-audit && PIPAPI_PYTHON_LOCATION="$v/bin/python" run "pip-audit $v" tail 60 pip-audit
    echo "-- pip list --outdated"
    # legacy-certs: pip's certifi bundle instead of the macOS trust service (see SSL_CERT_FILE)
    pipcert=--use-deprecated=legacy-certs
    "$v/bin/python" -m pip $pipcert --version >/dev/null 2>&1 || pipcert=
    run "pip list --outdated $v" head 60 "$v/bin/python" -m pip list --outdated --disable-pip-version-check --retries 1 $pipcert
  done
done
echo
if [ -s "$FAILS" ]; then
  echo "# INCOMPLETE: these steps failed, run them again outside the sandbox"
  sed 's/^/  - /' "$FAILS"
fi
echo "# done $(date '+%T')"
} 2>&1 | tee "$OUT"
echo
echo ">> result: $OUT"
[ -s "$FAILS" ] && exit 2
exit 0
