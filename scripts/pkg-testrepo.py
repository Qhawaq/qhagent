#!/usr/bin/env python3
"""Build three signed apt repositories of dummy packages for the pkg plugin e2e tests.

    pkg-testrepo.py <outdir> <port>

<outdir>/www/{internal,rogue,public}  repositories (serve <outdir>/www on http://127.0.0.1:<port>)
<outdir>/key.gpg                      signing key (Signed-By)
<outdir>/{internal,rogue,public}.sources  deb822 source files

internal  qh-test-lib 1.0, qh-test-app 1.0 + 1.1 (Depends lib), qh-test-dependent 1.0 (Depends app),
          qh-test-conflict 1.0 (Conflicts dependent)
rogue     qh-test-rogue 1.0          (configured on the host, NOT an allowed origin)
public    qh-test-pubonly 2.0        (emergency source, not configured on the host)

Only dpkg-deb and gpg are needed. Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
"""
import gzip
import hashlib
import os
import subprocess
import sys
import tempfile
from email.utils import formatdate

out, port = os.path.abspath(sys.argv[1]), sys.argv[2]
PKGS = {
    "internal": [
        ("qh-test-lib", "1.0", {}),
        ("qh-test-app", "1.0", {"Depends": "qh-test-lib"}),
        ("qh-test-app", "1.1", {"Depends": "qh-test-lib"}),
        ("qh-test-dependent", "1.0", {"Depends": "qh-test-app"}),
        ("qh-test-conflict", "1.0", {"Conflicts": "qh-test-dependent"}),
    ],
    "rogue": [("qh-test-rogue", "1.0", {})],
    "public": [("qh-test-pubonly", "2.0", {})],
}
gnupg = os.path.join(out, "gnupg")
os.makedirs(gnupg, mode=0o700, exist_ok=True)
env = dict(os.environ, GNUPGHOME=gnupg)
G = ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]


def run(cmd, **kw):
    subprocess.run(cmd, check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)


run(G + ["--quick-gen-key", "qhagent e2e test repository", "ed25519", "sign", "never"])
with open(os.path.join(out, "key.gpg"), "wb") as f:
    f.write(subprocess.run(["gpg", "--export"], env=env, check=True, capture_output=True).stdout)


def deb(name, ver, extra, pool):
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(f"{d}/DEBIAN")
        os.makedirs(f"{d}/usr/share/doc/{name}")
        with open(f"{d}/usr/share/doc/{name}/README", "w") as f:
            f.write(f"{name} {ver}: dummy package for the qhagent pkg e2e test\n")
        ctl = {"Package": name, "Version": ver, "Architecture": "all", "Maintainer": "qhagent e2e <e2e@localhost>",
               "Priority": "optional", "Section": "misc", "Description": "qhagent e2e dummy package", **extra}
        with open(f"{d}/DEBIAN/control", "w") as f:
            f.write("".join(f"{k}: {v}\n" for k, v in ctl.items()))
        path = os.path.join(pool, f"{name}_{ver}_all.deb")
        run(["dpkg-deb", "--root-owner-group", "-Zgzip", "--build", d, path])
        return ctl, path


for repo, pkgs in PKGS.items():
    root = os.path.join(out, "www", repo)
    pool = os.path.join(root, "pool")
    bindir = os.path.join(root, "dists", "stable", "main", "binary-amd64")
    os.makedirs(pool, exist_ok=True)
    os.makedirs(bindir, exist_ok=True)
    stanzas = []
    for name, ver, extra in pkgs:
        ctl, path = deb(name, ver, extra, pool)
        data = open(path, "rb").read()
        st = dict(ctl)
        st.update({"Filename": os.path.relpath(path, root), "Size": str(len(data)),
                   "SHA256": hashlib.sha256(data).hexdigest(), "MD5sum": hashlib.md5(data).hexdigest()})
        stanzas.append("".join(f"{k}: {v}\n" for k, v in st.items()))
    packages = "\n".join(stanzas).encode()
    open(os.path.join(bindir, "Packages"), "wb").write(packages)
    gz = gzip.compress(packages, mtime=0)
    open(os.path.join(bindir, "Packages.gz"), "wb").write(gz)
    files = "".join(f" {hashlib.sha256(b).hexdigest()} {len(b)} main/binary-amd64/{n}\n"
                    for n, b in (("Packages", packages), ("Packages.gz", gz)))
    release = (f"Origin: qhagent-e2e-{repo}\nLabel: qhagent-e2e-{repo}\nSuite: stable\nCodename: stable\n"
               f"Date: {formatdate(usegmt=True)}\nArchitectures: amd64\nComponents: main\nSHA256:\n{files}")
    rel = os.path.join(root, "dists", "stable", "Release")
    open(rel, "w").write(release)
    run(G + ["--yes", "--digest-algo", "SHA512", "--clearsign", "-o", rel.replace("Release", "InRelease"), rel])
    with open(os.path.join(out, f"{repo}.sources"), "w") as f:
        f.write(f"Types: deb\nURIs: http://127.0.0.1:{port}/{repo}\nSuites: stable\nComponents: main\n"
                f"Signed-By: {os.path.join(out, 'key.gpg')}\n")
print(f"repositories in {out}/www (http://127.0.0.1:{port}/{{internal,rogue,public}})")
