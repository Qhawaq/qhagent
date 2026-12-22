#!/usr/bin/env bash
# check-patch-dnf.sh - verify the patch-os plugin on a RHEL-like / Fedora host (dnf 4 or dnf5)
# against dnf's own frontends. No core needed: runs the plugin in standalone mode.
# Usage (as root, after building): scripts/check-patch-dnf.sh [path/to/qh-plugin-patch-os]
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
set -uo pipefail
cd "$(dirname "$0")/.."
P=${1:-target/release/qh-plugin-patch-os}; [[ -x $P ]] || P=target/debug/qh-plugin-patch-os
[[ -x $P ]] || { echo "build first: cargo build --release -p qh-plugin-patch-os"; exit 1; }
[[ -x /usr/bin/dnf ]] || { echo "dnf not found"; exit 1; }
T=$(mktemp -d)
"$P" --run scan > "$T/scan.json" 2> "$T/scan.err" || { cat "$T/scan.err"; exit 1; }
# references, computed by dnf itself (cache only, like the plugin)
dnf -C -q check-update > "$T/check-update.txt" 2>/dev/null; echo "check-update exit code: $?"
dnf -C -q updateinfo list --updates --security > "$T/sec.txt" 2>/dev/null || dnf -C -q advisory list --updates --security > "$T/sec.txt" 2>/dev/null
if [[ -n "${UNPRIV:-}" ]]; then  # optional: same scan as an unprivileged user (privilege "user")
  install -m 755 "$P" "$T/p"; su -s /bin/sh "$UNPRIV" -c "$T/p --run scan" > "$T/scan-user.json" 2>/dev/null
fi
python3 - "$T" <<'PY'
import json, os, re, sys
t = sys.argv[1]; s = json.load(open(f"{t}/scan.json")); errs = []
print(f"manager={s['manager']} status={s['status']} summary={s['summary']} reboot={s['reboot']} metadata={s['metadata']}")
for w in s.get("warnings", []): print("  warning:", w)
# dnf check-update: "name.arch  [epoch:]version-release  repo" (dnf4 may wrap long names)
tok = open(f"{t}/check-update.txt").read().split("Obsoleting")[0].split()
truth = {}
for i in range(0, len(tok) - 2, 3):
    na, evr = tok[i], tok[i + 1]
    if "." in na: n, a = na.rsplit(".", 1); truth[(n, a)] = evr
ours = {(u["name"], u["arch"]): u["available"] for u in s["updates"]}
if set(ours) != set(truth):
    errs.append(f"name.arch differ: only ours {sorted(set(ours)-set(truth))[:8]} only dnf {sorted(set(truth)-set(ours))[:8]}")
norm = lambda v: re.sub(r"^0:", "", v)
diff = [(k, ours[k], truth[k]) for k in set(ours) & set(truth) if norm(ours[k]) != norm(truth[k])]
if diff: errs.append(f"versions differ: {diff[:5]}")
sec_pk = set()
for l in open(f"{t}/sec.txt"):
    for tk in l.split():
        m = re.match(r"^(.+)-(?:\d+:)?[^-]+-[^-]+\.(\w+)$", tk)
        if m and m[2] in ("x86_64", "noarch", "i686", "aarch64", "ppc64le", "s390x"): sec_pk.add((m[1], m[2]))
ours_sec = {(u["name"], u["arch"]) for u in s["updates"] if u["security"]}
if ours_sec != sec_pk & set(ours):
    errs.append(f"security differ: only ours {sorted(ours_sec - sec_pk)[:8]} only dnf {sorted((sec_pk & set(ours)) - ours_sec)[:8]}")
if os.path.exists(f"{t}/scan-user.json"):
    su = json.load(open(f"{t}/scan-user.json"))
    if su["summary"] != s["summary"]: errs.append(f"unprivileged scan differs: {su['summary']}")
    else: print("unprivileged scan: same result")
print("\n".join("FAIL " + e for e in errs) if errs else f"PASS: {len(ours)} updates and {len(ours_sec)} security updates match dnf")
print(f"files in {t}")
sys.exit(1 if errs else 0)
PY
