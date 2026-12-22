#!/usr/bin/env bash
# End-to-end test of qhagent core (Linux, run as root: needs privilege drop + useradd).
# Requires: cargo, python3, openssl, curl.
# Usage: sudo scripts/e2e.sh [--release|--debug]   (default target/debug, built first unless SKIP_BUILD=1)
#        same as QH_PROFILE=release|debug (with sudo: sudo env QH_PROFILE=release scripts/e2e.sh)
#        QH_PKG=1: pkg plugin against three local signed apt repositories (adds and removes
#        two files in /etc/apt/sources.list.d and dummy qh-test-* packages; port QH_REPO_PORT, default 18090)
set -uo pipefail
cd "$(dirname "$0")/.."
PROFILE=${QH_PROFILE:-debug}
for a in "$@"; do
  case "$a" in
    --release) PROFILE=release ;;
    --debug) PROFILE=debug ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "unknown argument '$a' (use --release / --debug; options are environment variables, see --help)"; exit 64 ;;
  esac
done
case "$PROFILE" in debug) BFLAG="" ;; release) BFLAG="--release" ;; *) echo "QH_PROFILE must be debug or release"; exit 1 ;; esac
[[ -n "${SKIP_BUILD:-}" ]] || cargo build --workspace $BFLAG -q || exit 1
B=$PWD/target/$PROFILE
echo "binaries: $B (profile $PROFILE)"
# SKIP_BUILD with a profile that was not rebuilt would silently test old binaries
# each binary vs the sources of its own crate and of the workspace crates it depends on
declare -A DEPS=(
  [qhagent]="crates/qhagent crates/qh-protocol"
  [qhctl]="crates/qhctl crates/qh-protocol"
  [qh-plugin-hello]="plugins/qh-plugin-hello crates/qh-plugin-sdk crates/qh-protocol"
  [qh-plugin-inventory-software]="plugins/qh-plugin-inventory-software crates/qh-bom crates/qh-plugin-sdk crates/qh-protocol"
  [qh-plugin-inventory-hardware]="plugins/qh-plugin-inventory-hardware crates/qh-bom crates/qh-plugin-sdk crates/qh-protocol"
  [qh-plugin-patch-os]="plugins/qh-plugin-patch-os crates/qh-patch crates/qh-plugin-sdk crates/qh-protocol"
  [qh-plugin-patch-os-apply]="plugins/qh-plugin-patch-os-apply crates/qh-patch crates/qh-plugin-sdk crates/qh-protocol"
  [qh-plugin-pkg]="plugins/qh-plugin-pkg crates/qh-patch crates/qh-plugin-sdk crates/qh-protocol"
)
for exe in "${!DEPS[@]}"; do
  [[ -x "$B/$exe" ]] || { echo "missing $B/$exe: run cargo build $BFLAG --workspace"; exit 1; }
  # shellcheck disable=SC2086
  if [[ -n "$(find ${DEPS[$exe]} \( -name '*.rs' -o -name Cargo.toml \) -newer "$B/$exe" 2>/dev/null | head -1)" ]]; then
    echo "WARNING: $B/$exe is older than its sources: rebuild with 'cargo build $BFLAG --workspace'"; fi
done
T=${QH_T:-/tmp/qhtest}; export QH_T=$T; export QH_PORT=${QH_PORT:-8443}
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf "  \e[32mPASS\e[0m %s\n" "$1"; }
ko()   { FAIL=$((FAIL+1)); printf "  \e[31mFAIL\e[0m %s  (%s)\n" "$1" "$2"; }
# expect <name> <status> <error-substring|-> <json>
expect() {
  local got err
  got=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["status"])' <<<"$4" 2>/dev/null)
  err=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("error") or "")' <<<"$4" 2>/dev/null)
  if [[ "$got" == "$2" && ( "$3" == "-" || "$err" == *"$3"* ) ]]; then ok "$1"; else ko "$1" "status=$got err=$err"; fi
}

rm -rf "$T"; mkdir -p "$T"/{keys,plugins,state,pki}; chmod 755 "$T" "$T/plugins"
id qhagent-plugin >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin qhagent-plugin
for k in plugins jobs rogue; do "$B/qhctl" keygen "$T/keys/$k" >/dev/null; done
install -m 755 "$B/qh-plugin-hello" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-hello/packaging/hello.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-hello" --dir "$T/plugins" >/dev/null
install -m 755 "$B/qh-plugin-inventory-software" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-inventory-software/packaging/inventory-software.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-inventory-software" --dir "$T/plugins" >/dev/null
install -m 755 "$B/qh-plugin-inventory-hardware" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-inventory-hardware/packaging/inventory-hardware.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-inventory-hardware" --dir "$T/plugins" >/dev/null
install -m 755 "$B/qh-plugin-patch-os" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-patch-os/packaging/patch-os.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-patch-os" --dir "$T/plugins" >/dev/null
install -m 755 "$B/qh-plugin-patch-os-apply" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-patch-os-apply/packaging/patch-os-apply.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-patch-os-apply" --dir "$T/plugins" >/dev/null
install -m 755 "$B/qh-plugin-pkg" "$T/plugins/"
"$B/qhctl" sign-plugin --key "$T/keys/plugins.key" --manifest plugins/qh-plugin-pkg/packaging/pkg.manifest.template.json \
  --binary linux="$T/plugins/qh-plugin-pkg" --dir "$T/plugins" >/dev/null

cfg() { # $1 = allow_mutating, $2 = top-level/server block, $3 = trailing block (schedules)
cat > "$T/agent.toml" <<EOF
agent_id = "test01.site1"
state_dir = "$T/state"
plugin_dir = "$T/plugins"
allow_mutating = $1
$2
[trust]
plugin_keys = ["$(cat "$T/keys/plugins.pub")"]
job_keys = ["$(cat "$T/keys/jobs.pub")"]
[plugins]
enabled = ["hello", "inventory-software", "inventory-hardware", "patch-os", "patch-os-apply", "pkg"]
unprivileged_user = "qhagent-plugin"
${3:-}
EOF
}
cfg false ""
C="$B/qhagent -c $T/agent.toml"
job() { "$B/qhctl" sign-job --key "$T/keys/$1.key" --agent "$2" --plugin hello --action "$3" --params "${4:-null}" --ttl 1h --out "$5" 2>/dev/null; }

echo "== core <-> plugin"
r=$($C invoke hello ping 2>/dev/null); expect "invoke ping" ok - "$r"
uid=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["output"]["uid"])' <<<"$r")
[[ "$uid" == "$(id -u qhagent-plugin)" ]] && ok "privilege drop (uid $uid)" || ko "privilege drop" "uid=$uid"
# baseline: cost of a full invocation on this machine (agent start + plugin spawn), so the
# kill check measures the kill, not how fast the host is.
s=$(date +%s%N); $C invoke hello ping >/dev/null 2>&1; base=$(( ($(date +%s%N)-s)/1000000 ))
s=$(date +%s%N); r=$($C invoke hello sleep --params '{"secs":20}' 2>/dev/null); e=$(( ($(date +%s%N)-s)/1000000 ))
expect "manifest timeout enforced" timeout "timeout after 3s" "$r"
(( e < base + 3000 + 2000 )) && ok "killed promptly (${e} ms = 3000 timeout + $((e-3000)) overhead, baseline ${base} ms)" || ko "killed promptly" "${e} ms, baseline ${base} ms"

echo "== inventory-software"
$C invoke inventory-software collect > "$T/inv.json" 2>/dev/null
expect "inventory collect via core (unprivileged)" ok - "$(cat "$T/inv.json")"
python3 - "$T/inv.json" <<'PY' && ok "BOM matches dpkg-query (count, names, versions)" || ko "BOM matches dpkg-query" "see above"
import json, subprocess, sys
r = json.load(open(sys.argv[1])); b = r["output"]
assert r["output_format"] == "cyclonedx-1.6" and b["specVersion"] == "1.6"
out = subprocess.run(["dpkg-query","-W","-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n"], capture_output=True, text=True).stdout
truth = {(p, a): v for s, p, v, a in (l.split("\t") for l in out.splitlines()) if s.strip() in ("ii", "hi")}
ours = {(c["name"], [p["value"] for p in c["properties"] if p["name"] == "qh:arch"][0]): c["version"] for c in b["components"] if c.get("purl", "").startswith("pkg:deb/")}
osc = [c for c in b["components"] if c["type"] == "operating-system"]
assert len(osc) == 1, "exactly one operating-system component expected (Grype reads the distro from it)"
props = {p["name"]: p["value"] for p in osc[0].get("properties", [])}
assert props.get("syft:distro:id") and props.get("syft:distro:versionID"), "missing syft:distro properties"
assert b["metadata"]["component"]["type"] == "device"
if truth != ours:
    print("    missing:", list(set(truth) - set(ours))[:5], "extra:", list(set(ours) - set(truth))[:5]); sys.exit(1)
print(f"    {len(ours)} packages, OS {osc[0]['name']} {osc[0].get('version')} cpe {osc[0].get('cpe')}")
PY
python3 -c "import json,sys; json.dump(json.load(open(sys.argv[1]))['output'], open(sys.argv[2],'w'))" "$T/inv.json" "$T/bom.json"
chmod 644 "$T/bom.json"; echo "    BOM: $T/bom.json  (try: grype sbom:$T/bom.json)"
if python3 -c "import cyclonedx.validation.json" 2>/dev/null; then
  python3 scripts/validate-bom.py "$T/bom.json" >/dev/null && ok "BOM valid against CycloneDX 1.6 schema (strict)" || ko "CycloneDX schema" "$(python3 scripts/validate-bom.py "$T/bom.json")"
else
  echo "  SKIP CycloneDX schema validation (pip install 'cyclonedx-python-lib[json-validation]')"
fi
expect "invalid params rejected by plugin" failed "unknown source" "$($C invoke inventory-software collect --params '{"sources":["nope"]}' 2>/dev/null)"

echo "== inventory-hardware"
$C invoke inventory-hardware collect > "$T/hw.json" 2>/dev/null
expect "hardware collect via core (unprivileged)" ok - "$(cat "$T/hw.json")"
python3 - "$T/hw.json" "$T/inv.json" <<'PY' && ok "hardware BOM matches lsblk / lscpu / free / ip / dmidecode" || ko "hardware BOM ground truth" "see above"
# Ground truth from independent tools (not from the sysfs files the plugin reads, where possible)
import json, shutil, subprocess, sys
r = json.load(open(sys.argv[1])); b = r["output"]; sw = json.load(open(sys.argv[2]))["output"]
P = lambda c: {p["name"]: p["value"] for p in c.get("properties", [])}
run = lambda *a: subprocess.run(a, capture_output=True, text=True).stdout
dev = b["metadata"]["component"]; dp = P(dev); errs = []
def eq(what, ours, truth):
    if ours != truth: errs.append(f"{what}: ours={ours!r} truth={truth!r}")
assert r["output_format"] == "cyclonedx-1.6"
eq("device bom-ref == software BOM device", dev["bom-ref"], sw["metadata"]["component"]["bom-ref"])
comps = {c: [x for x in b["components"] if P(x).get("qh:hw:class") == c] for c in ("firmware","cpu","memory","disk","nic","tpm")}
# memory: free -b reports MemTotal in bytes
eq("memory bytes", int(dp["qh:hw:memory-bytes"]), int(run("free", "-b").splitlines()[1].split()[1]))
# CPU: threads total == lscpu CPU(s); model name
lc = {x["field"].rstrip(":"): x["data"] for x in json.loads(run("lscpu", "-J"))["lscpu"]}
eq("cpu threads", sum(int(P(c)["qh:cpu:threads"]) for c in comps["cpu"]), int(lc["CPU(s)"]))
if "Model name" in lc and lc.get("Vendor ID", "").startswith(("Genuine", "Authentic")):
    eq("cpu model", comps["cpu"][0]["name"], " ".join(lc["Model name"].split()))
# disks: lsblk physical disks (type disk, size > 0, not zram/loop/nbd)
lb = json.loads(run("lsblk", "-d", "-b", "-J", "-o", "NAME,SIZE,TYPE,SERIAL"))["blockdevices"]
truth = {d["name"]: int(d["size"]) for d in lb if d["type"] == "disk" and int(d["size"] or 0) > 0 and not d["name"].startswith(("zram", "loop", "nbd", "rbd"))}
ours = {P(c)["qh:disk:device"]: int(P(c)["qh:disk:size-bytes"]) for c in comps["disk"]}
eq("disks (name -> size)", ours, truth)
for d in lb:
    if d["name"] in ours and d.get("serial"):
        s = [P(c).get("qh:hw:serial") for c in comps["disk"] if P(c)["qh:disk:device"] == d["name"]][0]
        eq(f"disk {d['name']} serial", s, d["serial"].strip())
# NICs: iproute2 marks physical links with parentbus (pci, usb, virtio...)
if shutil.which("ip"):
    links = json.loads(run("ip", "-j", "-d", "link"))
    truth = {l["ifname"] for l in links if l.get("parentbus") and l.get("address", "00:00:00:00:00:00") != "00:00:00:00:00:00"}
    eq("physical NICs", {P(c)["qh:nic:interface"] for c in comps["nic"]}, truth)
# battery: UPower names the system battery "battery_*" (mouse_*, keyboard_*, ups_* are not)
if shutil.which("upower"):
    has = any("/battery_" in l for l in run("upower", "-e").splitlines())
    eq("internal battery (upower)", dp.get("qh:hw:battery"), str(has).lower())
    if has and dp.get("qh:hw:virtual") == "false":
        eq("form factor with battery", dp["qh:hw:form-factor"] in ("laptop", "server", "embedded"), True)
PH = {"to be filled by o.e.m.", "to be filled by oem", "default string", "not specified", "system manufacturer", "system product name",
      "system version", "system serial number", "none", "n/a", "o.e.m.", "oem", "unknown", "not available", "not applicable"}
# SMBIOS via dmidecode (reads the raw table as root; the plugin runs unprivileged)
if shutil.which("dmidecode"):
    dmi = lambda k: (lambda v: None if not v or v.lower() in PH else " ".join(v.split()))(run("dmidecode", "-s", k).strip())
    if dmi("system-manufacturer"):
        eq("vendor", dp.get("qh:hw:vendor"), dmi("system-manufacturer"))
        eq("model", dp.get("qh:hw:model"), dmi("system-product-name"))
        eq("bios version", (comps["firmware"] or [{}])[0].get("version"), dmi("bios-version"))
    ct = run("dmidecode", "-s", "chassis-type").strip()
    if ct and ct.lower() not in ("unknown", "other"):
        norm = lambda v: (v or "").lower().replace(" ", "").replace("-", "")
        eq("chassis type", norm(dp.get("qh:hw:chassis-type")), norm(ct))
    restricted = {p["value"] for p in b["metadata"].get("properties", []) if p["name"] == "qh:hw:restricted"}
    if dmi("system-serial-number") and "qh:hw:serial" not in dp and not restricted:
        errs.append("serial neither reported nor listed as restricted")
if errs:
    print("    " + "\n    ".join(errs)); sys.exit(1)
cls = {k: len(v) for k, v in comps.items() if v}
print(f"    {dev.get('description') or dev['name']} [{dp['qh:hw:form-factor']}] {cls} vulnerable-cpu-issues={dp.get('qh:cpu-vuln-vulnerable-count')} ms={[p['value'] for p in b['metadata']['properties'] if p['name'] == 'qh:collection-ms'][0]}")
r = [p["value"] for p in b["metadata"].get("properties", []) if p["name"] == "qh:hw:restricted"]
if r: print(f"    restricted (unprivileged): {r[0]}")
PY
python3 -c "import json,sys; json.dump(json.load(open(sys.argv[1]))['output'], open(sys.argv[2],'w'))" "$T/hw.json" "$T/hw-bom.json"; chmod 644 "$T/hw-bom.json"
if python3 -c "import cyclonedx.validation.json" 2>/dev/null; then
  python3 scripts/validate-bom.py "$T/hw-bom.json" >/dev/null && ok "hardware BOM valid against CycloneDX 1.6 schema (strict)" || ko "hardware CycloneDX schema" "$(python3 scripts/validate-bom.py "$T/hw-bom.json")"
else
  echo "  SKIP hardware CycloneDX schema validation (pip install 'cyclonedx-python-lib[json-validation]')"
fi
expect "hardware: params rejected" failed "no parameters" "$($C invoke inventory-hardware collect --params '{"x":1}' 2>/dev/null)"

echo "== patch-os"
if [[ -x /usr/bin/apt-get ]]; then
$C invoke patch-os scan > "$T/patch.json" 2>/dev/null
expect "patch scan via core (unprivileged)" ok - "$(cat "$T/patch.json")"
python3 - "$T/patch.json" <<'PY' && ok "patch scan matches apt list --upgradable / dpkg hold / kernel / lists age" || ko "patch scan ground truth" "see above"
# Ground truth from apt frontends and files the plugin does not use (apt list, apt-mark, ls /boot)
import json, os, re, subprocess, sys, time
r = json.load(open(sys.argv[1])); s = r["output"]; errs = []
env = dict(os.environ, LC_ALL="C.UTF-8")
run = lambda *a: subprocess.run(a, capture_output=True, text=True, env=env).stdout
def eq(what, ours, truth):
    if ours != truth: errs.append(f"{what}: ours={ours!r} truth={truth!r}")
eq("format", (r["output_format"], s["schema"], s["manager"]), ("json", "qh-patch-scan/1", "apt"))
host = run("hostname").strip()
eq("bom_ref", s["bom_ref"], f"host:{host}")
# every upgradable package (held, kept back and phased included) with its candidate
truth = {}
for l in run("apt", "list", "--upgradable").splitlines():
    m = re.match(r"^([^/]+)/\S+ (\S+) (\S+) \[upgradable from: (\S+)\]", l)
    if m: truth[(m[1], m[3])] = (m[4], m[2])
ours = {(u["name"], u.get("arch") or a): (u.get("installed"), u.get("available"))
        for u in s["updates"] if u["action"] == "upgrade" for a in [next((k[1] for k in truth if k[0] == u["name"]), None)]}
eq("upgradable (name, arch) -> (installed, candidate)", ours, truth)
held = set(run("apt-mark", "showhold").split())
eq("held", {u["name"] for u in s["updates"] if u["state"] == "held"}, held & {k[0] for k in truth})
sm = s["summary"]
eq("summary total", sm["total"], len(s["updates"]))
eq("summary security", sm["security"], sum(1 for u in s["updates"] if u["security"] is True))
for u in s["updates"]:
    if u["security"] and not u.get("security_basis"): errs.append(f"{u['name']}: security without basis")
# reboot: /run/reboot-required, newest kernel of the running flavour (dpkg compare, sort -V order)
rel = os.uname().release; fl = re.sub(r"^[\d.]+-[\d.]+[-+]", "", rel)
ks = [f[8:] for f in os.listdir("/boot") if f.startswith("vmlinuz-") and f[8:9].isdigit() and re.sub(r"^[\d.]+-[\d.]+[-+]", "", f[8:]) == fl]
newer = [k for k in ks if subprocess.run(["dpkg", "--compare-versions", k, "gt", rel]).returncode == 0]
eq("reboot required", s["reboot"]["required"], os.path.exists("/run/reboot-required") or bool(newer))
# metadata age: lists/partial mtime (or the update-notifier stamp, whichever is newer)
st = max(os.path.getmtime(p) for p in ("/var/lib/apt/lists/partial", "/var/lib/apt/periodic/update-success-stamp") if os.path.exists(p))
age = s["metadata"].get("age_secs")
if age is None or abs((time.time() - st) - age) > 120: errs.append(f"metadata age {age} vs {int(time.time() - st)}")
if errs: print("    " + "\n    ".join(errs)); sys.exit(1)
print(f"    {sm['total']} updates: {sm['security']} security, {sm['unclassified']} unclassified, {sm['deferred']} deferred; "
      f"reboot={s['reboot']['required']} {s['reboot'].get('reasons', [])}; metadata {age // 3600} h old; status {s['status']}; {s['collection_ms']} ms")
PY
# unattended-upgrades is the reference implementation of "which upgrades are security fixes"
UUPY=""; for p in /usr/bin/python3 /usr/bin/python3.[0-9] /usr/bin/python3.[0-9][0-9]; do [[ -x $p ]] && $p -c "import apt_pkg" 2>/dev/null && { UUPY=$p; break; }; done
if [[ -x /usr/bin/unattended-upgrade && -n "$UUPY" ]]; then
  timeout 900 $UUPY /usr/bin/unattended-upgrade --dry-run --debug > "$T/uu.log" 2>&1
  python3 - "$T/patch.json" "$T/uu.log" <<'PY' && ok "security updates == unattended-upgrade --dry-run" || ko "security vs unattended-upgrades" "see above"
import json, re, sys
s = json.load(open(sys.argv[1]))["output"]; log = open(sys.argv[2]).read()
m = re.search(r"^Allowed origins are: (.*)$", log, re.M)
arch = [a for a in re.findall(r"a=([^,\s]+)", m[1] if m else "")]
if any(not a.endswith("-security") and "-" in a for a in arch):
    print(f"    SKIP-equivalent: Allowed-Origins include non-security pockets {arch}"); sys.exit(0)
up = re.search(r"^Packages that will be upgraded: (.*)$", log, re.M)
uu = set(up[1].split()) if up else set()
sec = {u["name"] for u in s["updates"] if u["security"] and u["state"] == "ready"}
by = {u["name"]: u for u in s["updates"]}
# UU's default origins also include the release pocket: anything extra must come only from there
extra = {n for n in uu - sec if not (n in by and all("-" not in o.rsplit("/", 1)[-1] for o in by[n].get("origins", [])))}
if sec - uu or extra:
    print(f"    only ours: {sorted(sec - uu)}  only unattended-upgrades: {sorted(extra)}"); sys.exit(1)
print(f"    {len(sec)} security updates, same set as unattended-upgrades")
PY
else
  echo "  SKIP unattended-upgrades comparison (apt-get install unattended-upgrades python3-apt)"
fi
expect "patch-os: unknown param rejected" failed "unknown parameter" "$($C invoke patch-os scan --params '{"nope":1}' 2>/dev/null)"
else
  echo "  SKIP patch-os e2e: apt not present (dnf hosts: run scripts/check-patch-dnf.sh)"
fi

echo "== patch-os diagnose / patch-os-apply (repair, install)"
r=$($C invoke patch-os diagnose 2>/dev/null)
expect "diagnose via core (unprivileged)" ok - "$r"
python3 -c 'import json,sys; d=json.loads(sys.stdin.read())["output"]; print("    healthy=%s recommended_level=%s findings=%s" % (d["healthy"], d["recommended_level"], [(f["fault"], f["level"]) for f in d["findings"]]))' <<<"$r"
CAPS='allowed_capabilities = ["fs.read", "fs.write", "proc.exec", "registry.read", "registry.write", "wmi.read", "wua.read", "wua.install", "pkg.install", "pkg.remove", "net.outbound", "service.control", "system.reboot"]'
jp() { "$B/qhctl" sign-job --key "$T/keys/jobs.key" --agent test01.site1 --plugin patch-os-apply --action "$1" --params "$2" --ttl 2h --out "$3" 2>/dev/null; }
# envelope field helper: out <json> <python expression on the output>
out() { python3 -c 'import json,sys; o=json.loads(sys.stdin.read())["output"]; print(eval(sys.argv[1]))' "$2" <<<"$1"; }
cfg true ""
jp repair '{"max_level":1}' "$T/r0.json"
expect "patch-os-apply not loaded without capability grant" rejected "not loaded" "$($C apply-job "$T/r0.json" 2>/dev/null)"
cfg false "" "$CAPS"
jp repair '{"max_level":1}' "$T/r1.json"
expect "repair job blocked by allow_mutating=false" rejected "host policy" "$($C apply-job "$T/r1.json" 2>/dev/null)"
cfg true "" "$CAPS"
expect "repair from local CLI rejected" rejected "requires a signed job" "$($C invoke patch-os-apply repair 2>/dev/null)"
# busy = someone holds a dpkg/apt/rpm lock (/proc/locks), not a process name: Ubuntu keeps an idle
# unattended-upgrade-shutdown daemon (comm "unattended-upgr") running all the time
if [[ -e /var/lib/dpkg/lock-frontend ]]; then
  cp /bin/sleep "$T/unattended-upgr"; "$T/unattended-upgr" 60 & IDLE=$!
  python3 -c 'import fcntl,time; f=open("/var/lib/dpkg/lock-frontend","a"); fcntl.lockf(f, fcntl.LOCK_EX|fcntl.LOCK_NB); time.sleep(60)' & LK=$!; sleep 1
  r=$($C invoke patch-os diagnose --params '{"online":false}' 2>/dev/null)
  [[ "$(out "$r" '[f["fault"] for f in o["findings"]].count("busy"), o["checks"].get("busy","")')" == *"(1, 'python3["* ]] \
    && ok "busy: lock holder detected ($(out "$r" 'o["checks"]["busy"]'))" || ko "busy: lock holder" "$(out "$r" 'o["checks"].get("busy")')"
  jp repair '{"busy_wait_secs":0}' "$T/rb.json"; r=$($C apply-job "$T/rb.json" 2>/dev/null)
  [[ "$(out "$r" 'o["outcome"], o["levels_run"]')" == "('not-repairable', [])" ]] \
    && ok "repair with a lock held: nothing touched (not-repairable)" || ko "repair with lock held" "$(out "$r" 'o["outcome"], o["levels_run"]')"
  kill $LK 2>/dev/null; wait $LK 2>/dev/null
  r=$($C invoke patch-os diagnose --params '{"online":false}' 2>/dev/null)
  [[ "$(out "$r" '[f["fault"] for f in o["findings"]].count("busy")')" == "0" ]] \
    && ok "busy: idle daemon named unattended-upgr ignored" || ko "busy: idle daemon" "$(out "$r" 'o["checks"].get("busy")')"
  kill $IDLE 2>/dev/null; wait $IDLE 2>/dev/null
fi
if [[ -n "${QH_FAULTS:-}" && -x /usr/bin/apt-get ]]; then
  # fault 1: package unpacked but never configured (interrupted dpkg) -> level 1
  ( cd "$T" && apt-get download -q hello >/dev/null 2>&1 ); dpkg -r hello >/dev/null 2>&1; dpkg --unpack "$T"/hello_*.deb >/dev/null 2>&1
  jp repair '{}' "$T/r2.json"; r=$($C apply-job "$T/r2.json" 2>/dev/null)
  st=$(dpkg-query -W -f='${db:Status-Abbrev}' hello 2>/dev/null | tr -d ' ')
  [[ "$(out "$r" 'o["outcome"], o["levels_run"], o["before"]["findings"][0]["fault"]')" == "('fixed', [1], 'interrupted')" && "$st" == "ii" ]] \
    && ok "fault: interrupted dpkg fixed at level 1 (hello now $st)" || ko "fault: interrupted dpkg" "$(out "$r" 'o["outcome"], o["levels_run"]') dpkg=$st"
  dpkg -r hello >/dev/null 2>&1
  # fault 2: corrupt package index -> level 1 fails, escalates to level 2, lists rebuilt, backup kept
  F=$(ls /var/lib/apt/lists/*_Packages* | head -1)
  python3 -c "import sys; p=sys.argv[1]; d=open(p,'rb').read(); open(p,'wb').write(d[:len(d)//2])" "$F"
  jp repair '{}' "$T/r3.json"; r=$($C apply-job "$T/r3.json" 2>/dev/null)
  [[ "$(out "$r" 'o["outcome"], o["levels_run"], o["before"]["recommended_level"]')" == "('fixed', [1, 2], 2)" ]] && apt-get check >/dev/null 2>&1 \
    && ok "fault: corrupt package lists fixed at level 2 (backup $(out "$r" '[s.get("backup") for s in o["steps"] if s.get("backup")][0]'))" \
    || ko "fault: corrupt package lists" "$(out "$r" 'o["outcome"], o["levels_run"]')"
  # fault 3: the default escalation stops at 2: a level-3 need is reported, not executed
  jp repair '{"max_level":1}' "$T/r4.json"; python3 -c "import sys; p=sys.argv[1]; d=open(p,'rb').read(); open(p,'wb').write(d[:len(d)//2])" "$F"
  r=$($C apply-job "$T/r4.json" 2>/dev/null)
  [[ "$(out "$r" 'o["outcome"], o["levels_run"], o.get("next_level")')" == "('needs-higher-level', [1], 2)" ]] \
    && ok "escalation capped by max_level (needs level 2, job allows 1)" || ko "max_level cap" "$(out "$r" 'o["outcome"], o["levels_run"], o.get("next_level")')"
  jp repair '{}' "$T/r5.json"; $C apply-job "$T/r5.json" >/dev/null 2>&1   # leave the host clean
else
  jp repair '{"max_level":1}' "$T/r2.json"; r=$($C apply-job "$T/r2.json" 2>/dev/null)
  expect "repair via signed job" ok - "$r"
  echo "    outcome $(out "$r" 'o["outcome"]'), levels $(out "$r" 'o["levels_run"]')  (provoked faults: QH_FAULTS=1)"
fi
if [[ -n "${QH_INSTALL:-}" && -x /usr/bin/apt-get ]]; then
  sec0=$($C invoke patch-os scan 2>/dev/null | python3 -c 'import json,sys; o=json.loads(sys.stdin.read())["output"]; print(sum(1 for u in o["updates"] if u["security"] and u["state"]=="ready"))')
  jp install '{"select":"security"}' "$T/i1.json"; r=$($C apply-job "$T/i1.json" 2>/dev/null)
  echo "$r" > "$T/install.json"
  sec1=$($C invoke patch-os scan 2>/dev/null | python3 -c 'import json,sys; o=json.loads(sys.stdin.read())["output"]; print(sum(1 for u in o["updates"] if u["security"] and u["state"]=="ready"))')
  res=$(out "$r" 'o["outcome"], sum(1 for i in o["items"] if i["result"]=="installed"), sum(1 for i in o["items"] if i["result"]=="failed")')
  [[ "$(out "$r" 'o["outcome"]')" =~ ^(ok|nothing-to-do)$ && "$sec1" == "0" ]] \
    && ok "install security updates via signed job: $sec0 -> $sec1 pending $res, reboot required $(out "$r" 'o["reboot_required"]')" \
    || ko "install security updates" "$res, pending security $sec0 -> $sec1 (see $T/install.json)"
fi
echo "== pkg (install / remove)"
jk() { "$B/qhctl" sign-job --key "$T/keys/jobs.key" --agent test01.site1 --plugin pkg --action "$1" --params "$2" --ttl 2h --out "$3" 2>/dev/null; }
# pkgr <action> <params> → envelope of the signed job run through the core
NJ=0; pkgr() { NJ=$((NJ+1)); jk "$1" "$2" "$T/k$NJ.json"; $C apply-job "$T/k$NJ.json" 2>/dev/null; }
dver() { dpkg-query -W -f='${db:Status-Abbrev}${Version}' "$1" 2>/dev/null | sed -n 's/^ii *//p'; }
cfg true ""
expect "pkg not loaded without capability grant" rejected "not loaded" "$(pkgr install '{"packages":["x"]}')"
cfg true "" "$CAPS"
expect "pkg install from local CLI rejected" rejected "requires a signed job" "$($C invoke pkg install --params '{"packages":["x"]}' 2>/dev/null)"
rm -f "$T/pkg-policy.toml"
r=$(pkgr install '{"packages":["qh-test-app"],"refresh":false}')
[[ "$(out "$r" 'o["outcome"], o["violations"][0]["rule"]')" == "('rejected', 'policy')" ]] \
  && ok "install without host policy refused (fail closed)" || ko "install without policy" "$(out "$r" 'o["outcome"], o["violations"]')"
r=$(pkgr install '{"packages":["a;rm -rf /"]}'); expect "pkg: shell metacharacters in a name rejected" failed "invalid name" "$r"
if [[ -n "${QH_PKG:-}" && -x /usr/bin/apt-get ]]; then
  RP=${QH_REPO_PORT:-18090}; R="$T/repo"; mkdir -p "$R"; chmod 755 "$R"
  python3 -I scripts/pkg-testrepo.py "$R" "$RP" >/dev/null || ko "test repositories" "pkg-testrepo.py failed"
  chmod -R a+rX "$R/www" "$R/key.gpg"
  python3 -m http.server "$RP" --bind 127.0.0.1 --directory "$R/www" >"$T/repo-http.log" 2>&1 & HP=$!
  cleanup_pkg() {
    kill $HP 2>/dev/null; wait $HP 2>/dev/null
    dpkg --purge qh-test-conflict qh-test-dependent qh-test-app qh-test-lib qh-test-rogue qh-test-pubonly >/dev/null 2>&1
    rm -f /etc/apt/sources.list.d/qh-e2e-internal.sources /etc/apt/sources.list.d/qh-e2e-rogue.sources
    rm -f /var/lib/apt/lists/127.0.0.1:"${RP}"_*
  }
  trap cleanup_pkg EXIT
  for _ in $(seq 1 30); do curl -s -o /dev/null "http://127.0.0.1:$RP/internal/dists/stable/InRelease" && break; sleep 0.2; done
  install -m 644 "$R/internal.sources" /etc/apt/sources.list.d/qh-e2e-internal.sources
  install -m 644 "$R/rogue.sources" /etc/apt/sources.list.d/qh-e2e-rogue.sources
  install -m 644 "$R/public.sources" "$T/pkg-public.sources"
  printf 'protected = ["qh-test-lib"]\n[internal]\napt_uris = ["http://127.0.0.1:%s/internal"]\n[public]\napt_sources = "%s"\napt_uris = ["http://127.0.0.1:%s/public"]\n' \
    "$RP" "$T/pkg-public.sources" "$RP" > "$T/pkg-policy.toml"
  chmod 644 "$T/pkg-policy.toml"
  # the host's own lists must never learn about the public repository
  lists0=$(ls /var/lib/apt/lists | grep -c ":${RP}_public")

  r=$(pkgr install '{"packages":["qh-test-app"],"dry_run":true}')
  [[ "$(out "$r" 'o["outcome"], [(e["name"], e["reason"], e["origin"].split("/")[-1]) for e in o["plan"]]')" == "('planned', [('qh-test-lib', 'dependency', 'internal'), ('qh-test-app', 'requested', 'internal')])" && -z "$(dver qh-test-app)" ]] \
    && ok "dry run: plan with dependency and origins, nothing installed" || ko "dry run" "$(out "$r" 'o["outcome"], o["plan"], o.get("warnings")')"
  r=$(pkgr install '{"packages":["qh-test-app"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], o["items"][0]["result"], o["items"][0]["after"]')" == "('ok', 'installed', '1.1')" && "$(dver qh-test-app)" == "1.1" && "$(dver qh-test-lib)" == "1.0" ]] \
    && ok "install from internal repository: qh-test-app 1.1 + dependency (dpkg confirms)" || ko "install internal" "$(out "$r" 'o["outcome"], o["items"], o.get("warnings"), o.get("log_tail")')"
  r=$(pkgr install '{"packages":["qh-test-app"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], o["items"][0]["result"]')" == "('nothing-to-do', 'already-installed')" ]] \
    && ok "install again: already-installed, nothing done" || ko "install again" "$(out "$r" 'o["outcome"], o["items"]')"
  r=$(pkgr install '{"packages":[{"name":"qh-test-app","version":"1.0"}],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], [v["rule"] for v in o["violations"]]')" == "('rejected', ['downgrade'])" && "$(dver qh-test-app)" == "1.1" ]] \
    && ok "pinned older version without allow_downgrade: rejected" || ko "downgrade rejected" "$(out "$r" 'o["outcome"], o["violations"]')"
  r=$(pkgr install '{"packages":[{"name":"qh-test-app","version":"1.0"}],"refresh":false,"allow_downgrade":true}')
  [[ "$(out "$r" 'o["outcome"], o["plan"][0]["op"]')" == "('ok', 'downgrade')" && "$(dver qh-test-app)" == "1.0" ]] \
    && ok "pinned version 1.0 with allow_downgrade: installed" || ko "downgrade allowed" "$(out "$r" 'o["outcome"], o["plan"], o.get("log_tail")')"
  r=$(pkgr install '{"packages":["qh-test-app"],"refresh":false,"upgrade":true}')
  [[ "$(out "$r" 'o["outcome"], o["plan"][0]["op"]')" == "('ok', 'upgrade')" && "$(dver qh-test-app)" == "1.1" ]] \
    && ok "upgrade:true brings it back to the candidate 1.1" || ko "upgrade" "$(out "$r" 'o["outcome"], o["plan"]')"
  r=$(pkgr install '{"packages":["qh-test-rogue"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], [v["rule"] for v in o["violations"]]')" == "('rejected', ['origin-not-allowed'])" && -z "$(dver qh-test-rogue)" ]] \
    && ok "package from a configured but not allowed source: rejected, not installed" || ko "rogue origin" "$(out "$r" 'o["outcome"], o["violations"]')"
  r=$(pkgr install '{"packages":["qh-test-pubonly"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], [v["rule"] for v in o["violations"]]')" == "('rejected', ['not-found'])" ]] \
    && ok "public-only package with source internal: not found" || ko "public-only internal" "$(out "$r" 'o["outcome"], o["violations"]')"
  r=$(pkgr install '{"packages":["qh-test-pubonly"],"source":"public"}')
  lists1=$(ls /var/lib/apt/lists | grep -c ":${RP}_public"); listsi=$(ls /var/lib/apt/lists | grep -c ":${RP}_internal")
  [[ "$(out "$r" 'o["outcome"], o["emergency"], o["items"][0]["origin"].split("/")[-1], len(o.get("findings",[]))')" == "('ok', True, 'public', 1)" && "$(dver qh-test-pubonly)" == "2.0" ]] \
    && ok "emergency install from the public source (finding: no updates from internal)" || ko "public install" "$(out "$r" 'o["outcome"], o["items"], o.get("violations"), o.get("warnings")')"
  [[ "$lists0" == "0" && "$lists1" == "0" && "$listsi" -gt 0 && -z "$(ls /var/lib/qhagent 2>/dev/null | grep pkg-public)" ]] \
    && ok "public source left no trace: host lists unchanged, temporary config removed" || ko "public source cleanup" "public lists $lists0->$lists1 (internal $listsi), $(ls /var/lib/qhagent 2>/dev/null)"
  r=$(pkgr install '{"packages":["qh-test-dependent"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"]')" == "ok" && "$(dver qh-test-dependent)" == "1.0" ]] && ok "install qh-test-dependent" || ko "install dependent" "$(out "$r" 'o["outcome"], o.get("violations")')"
  r=$(pkgr install '{"packages":["qh-test-conflict"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], [v["rule"] for v in o["violations"]], [e["name"] for e in o["plan"] if e["reason"]=="extra"]')" == "('rejected', ['extra-removal'], ['qh-test-dependent'])" && "$(dver qh-test-dependent)" == "1.0" ]] \
    && ok "install that would remove a conflicting package: rejected" || ko "conflict" "$(out "$r" 'o["outcome"], o["violations"], o["plan"]')"
  r=$(pkgr remove '{"packages":["qh-test-app"]}')
  [[ "$(out "$r" 'o["outcome"], [v["rule"] for v in o["violations"]]')" == "('rejected', ['extra-removal'])" && "$(dver qh-test-app)" == "1.1" ]] \
    && ok "remove with cascade (dependent would go too): rejected, nothing removed" || ko "cascade" "$(out "$r" 'o["outcome"], o["violations"]')"
  r=$(pkgr remove '{"packages":["qh-test-lib"],"max_extra_removals":5}')
  [[ "$(out "$r" 'o["outcome"], sorted(set(v["rule"] for v in o["violations"]))')" == "('rejected', ['protected'])" && "$(dver qh-test-lib)" == "1.0" ]] \
    && ok "remove of a package protected by the host policy: rejected" || ko "protected (policy)" "$(out "$r" 'o["outcome"], o["violations"]')"
  r=$(pkgr remove '{"packages":["bash"],"dry_run":true}')
  # apt 3 (Ubuntu 26.04) may also put an Inst line in this plan: other rules may fire too
  [[ "$(out "$r" 'o["outcome"], "protected" in [v["rule"] for v in o["violations"]]')" == "('rejected', True)" && -n "$(dver bash)" ]] \
    && ok "remove of an Essential package (bash): rejected as protected" || ko "protected (essential)" "$(out "$r" 'o["outcome"], o["violations"], o["plan"]')"
  echo "    bash plan: $(out "$r" '[(e["name"], e["op"], e.get("to")) for e in o["plan"]]')"
  r=$(pkgr remove '{"packages":["qh-test-app"],"allow_removals":["qh-test-dependent"]}')
  [[ "$(out "$r" 'o["outcome"], o["items"][0]["result"], sorted(e["name"] for e in o["plan"])')" == "('ok', 'removed', ['qh-test-app', 'qh-test-dependent'])" && -z "$(dver qh-test-app)$(dver qh-test-dependent)" && "$(dver qh-test-lib)" == "1.0" ]] \
    && ok "remove with the dependent explicitly accepted: both removed, dependency kept" || ko "remove accepted" "$(out "$r" 'o["outcome"], o["items"], o["plan"]')"
  sed -i 's/^protected = .*/protected = []/' "$T/pkg-policy.toml"
  pkgr install '{"packages":["qh-test-app"],"refresh":false}' >/dev/null
  apt-mark auto qh-test-lib >/dev/null 2>&1
  # an orphan that already existed before the job (like libsocket-getaddrinfo-perl on a desktop)
  dpkg -i "$R"/www/rogue/pool/qh-test-rogue_1.0_all.deb >/dev/null 2>&1; apt-mark auto qh-test-rogue >/dev/null 2>&1
  r=$(pkgr remove '{"packages":["qh-test-app"],"autoremove":true,"purge":true}')
  [[ "$(out "$r" 'o["outcome"], sorted((e["name"], e["op"], e["reason"]) for e in o["plan"])')" == "('ok', [('qh-test-app', 'purge', 'requested'), ('qh-test-lib', 'purge', 'autoremove')])" && -z "$(dver qh-test-lib)" ]] \
    && ok "purge with autoremove: only the dependency it orphaned is removed" || ko "autoremove" "$(out "$r" 'o["outcome"], o["plan"]')"
  [[ "$(dver qh-test-rogue)" == "1.0" && "$(out "$r" 'any("qh-test-rogue" in w for w in o.get("warnings",[]))')" == "True" ]] \
    && ok "autoremove leaves pre-existing orphans alone (reported as warning)" || ko "pre-existing orphan" "rogue=$(dver qh-test-rogue) $(out "$r" 'o.get("warnings")')"
  r=$(pkgr remove '{"packages":["qh-test-app"]}')
  [[ "$(out "$r" 'o["outcome"], o["items"][0]["result"]')" == "('nothing-to-do', 'not-installed')" ]] \
    && ok "remove of a package not installed: nothing to do" || ko "remove absent" "$(out "$r" 'o["outcome"], o["items"]')"
  chmod 666 "$T/pkg-policy.toml"
  r=$(pkgr install '{"packages":["qh-test-app"],"refresh":false}')
  [[ "$(out "$r" 'o["outcome"], o["violations"][0]["rule"]')" == "('rejected', 'policy')" && -z "$(dver qh-test-app)" ]] \
    && ok "world-writable host policy: nothing installed" || ko "insecure policy" "$(out "$r" 'o["outcome"], o["violations"]')"
  chmod 644 "$T/pkg-policy.toml"
  cleanup_pkg; trap - EXIT
else
  echo "  SKIP pkg install/remove against local repositories (QH_PKG=1 to run)"
fi
cfg false ""

echo "== policy"
expect "mutating from local CLI rejected" rejected "requires a signed job" "$($C invoke hello echo 2>/dev/null)"
job jobs test01.site1 echo '{"m":1}' "$T/j1.json"
expect "mutating job with allow_mutating=false rejected" rejected "host policy" "$($C apply-job "$T/j1.json" 2>/dev/null)"
cfg true ""
job jobs test01.site1 echo '{"m":2}' "$T/j2.json"
expect "signed mutating job accepted" ok - "$($C apply-job "$T/j2.json" 2>/dev/null)"
expect "replay rejected" rejected "replay" "$($C apply-job "$T/j2.json" 2>/dev/null)"
job rogue test01.site1 echo null "$T/j3.json"
expect "untrusted signing key rejected" rejected "no trusted key" "$($C apply-job "$T/j3.json" 2>/dev/null)"
job jobs pc99.site2 echo null "$T/j4.json"
expect "wrong target rejected" rejected "not addressed" "$($C apply-job "$T/j4.json" 2>/dev/null)"
python3 - "$T" <<'P'
import json,base64,sys,uuid
t=sys.argv[1]; j=json.load(open(t+'/j2.json')); p=json.loads(base64.b64decode(j['payload']))
p['params']={'m':'tampered'}; p['job_id']=str(uuid.uuid4()); j['payload']=base64.b64encode(json.dumps(p).encode()).decode()
json.dump(j,open(t+'/j5.json','w'))
P
expect "tampered payload rejected" rejected "signature verification failed" "$($C apply-job "$T/j5.json" 2>/dev/null)"
expect "unknown action rejected" rejected "not declared" "$($C invoke hello format-disk 2>/dev/null)"

echo "== integrity"
cp "$T/plugins/qh-plugin-hello" "$T/hello.bak"; printf 'x' >> "$T/plugins/qh-plugin-hello"
expect "modified plugin binary not loaded" rejected "not loaded" "$($C invoke hello ping 2>/dev/null)"
cp "$T/hello.bak" "$T/plugins/qh-plugin-hello"
chmod 777 "$T/plugins/qh-plugin-hello"
expect "world-writable plugin not loaded" rejected "not loaded" "$($C invoke hello ping 2>/dev/null)"
chmod 755 "$T/plugins/qh-plugin-hello"
sed -i 's/"privilege": "user"/"privilege": "elevated"/' "$T/plugins/hello.manifest.json"
grep -q '"elevated"' "$T/plugins/hello.manifest.json" || ko "manifest tamper setup" "sed did not match"
expect "manifest escalated to elevated -> not loaded" rejected "not loaded" "$($C invoke hello ping 2>/dev/null)"
sed -i 's/"privilege": "elevated"/"privilege": "user"/' "$T/plugins/hello.manifest.json"
expect "restored plugin loads again" ok - "$($C invoke hello ping 2>/dev/null)"

echo "== ipc authentication"
$C run 2>"$T/d1.log" & DP=$!
SOCK=""; for _ in $(seq 1 150); do SOCK=$(ls "$T"/state/run/*.sock 2>/dev/null | head -1); [[ -n "$SOCK" ]] && break; sleep 0.1; done
[[ -n "$SOCK" ]] || ko "daemon socket" "not created within 15 s"
out=$(su -s /bin/sh qhagent-plugin -c "QHAGENT_IPC=$SOCK QHAGENT_TOKEN=deadbeef $T/plugins/qh-plugin-hello" 2>&1)
[[ "$out" == *"unknown token"* ]] && ok "forged IPC token rejected" || ko "forged IPC token rejected" "$out"
kill $DP; wait $DP 2>/dev/null

echo "== server (mock, mTLS)"
( cd "$T/pki"
  openssl req -x509 -newkey ed25519 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=qh-test-ca" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
  printf "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n" > s.ext
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 2 -extfile s.ext 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout agent.key -out agent.csr -subj "/CN=test01.site1" 2>/dev/null
  printf "extendedKeyUsage=clientAuth\n" > c.ext
  openssl x509 -req -in agent.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out agent.pem -days 2 -extfile c.ext 2>/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue.key -out rogue.pem -days 1 -subj "/CN=test01.site1" 2>/dev/null )
cfg true "[server]
url = \"https://localhost:${QH_PORT}\"
ca_cert = \"$T/pki/ca.pem\"
client_cert = \"$T/pki/agent.pem\"
client_key = \"$T/pki/agent.key\"
poll_interval = \"2s\"
poll_jitter = \"0s\"" "[[schedule]]
plugin = \"hello\"
action = \"ping\"
every = \"1h\""
spooled=$(ls "$T/state/spool" | wc -l)
job jobs test01.site1 echo '{"via":"server"}' "$T/js.json"
rm -f "$T/server_rx.jsonl"; python3 tests/mockserver.py "$T/js.json" & SP=$!; sleep 1
$C run 2>"$T/d2.log" & DP=$!; sleep 12; kill $DP; wait $DP 2>/dev/null
left=$(ls "$T/state/spool" | wc -l)
(( left == 0 )) && ok "spool flushed ($spooled offline results uploaded)" || ko "spool flushed" "$left left"
grep -q '"kind": "heartbeat"' "$T/server_rx.jsonl" && ok "heartbeat received" || ko "heartbeat received" "-"
grep -q '"via": "server"' "$T/server_rx.jsonl" && ok "job from server executed and reported" || ko "job from server" "-"
grep -q '"origin": "schedule"' "$T/server_rx.jsonl" && ok "scheduled result reported" || ko "scheduled result" "-"
code=$(curl -s -o /dev/null -w "%{http_code}" --cacert "$T/pki/ca.pem" --cert "$T/pki/rogue.pem" --key "$T/pki/rogue.key" "https://localhost:${QH_PORT}/api/v1/agent/jobs?agent_id=test01.site1" 2>/dev/null)
[[ "$code" != "200" ]] && ok "client cert from foreign CA refused (http=$code)" || ko "foreign client cert" "$code"
kill $SP 2>/dev/null

echo "== audit"
$C audit-verify 2>/dev/null | grep -q "audit chain OK" && ok "audit chain intact" || ko "audit chain intact" "-"
python3 - "$T/state/audit.jsonl" <<'P'
import sys; p=sys.argv[1]; L=open(p).read().splitlines(); L[3]=L[3].replace('"event":"','"event":"x'); open(p,'w').write("\n".join(L)+"\n")
P
$C audit-verify >/dev/null 2>&1 && ko "audit tamper detected" "not detected" || ok "audit tamper detected"

echo; echo "RESULT: $PASS passed, $FAIL failed"; exit $(( FAIL > 0 ))
