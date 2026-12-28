# qhagent

Universal endpoint agent for Linux and Windows, written in Rust: software and hardware inventory,
operating system updates and package management, driven by signed jobs.

The **core** contains no domain logic. It handles identity, mutual TLS, verification of signed jobs,
plugin supervision and auditing. Inventory, patching and packages are **plugins**: separate, signed
processes that run with the least privilege they need. The agent opens **no listening port**.

> **Status: pre-release (0.1.3).** Tested end to end on Linux with apt, and on Windows 11, Windows
> Server 2022 and 2025. Windows programs are **not code-signed** yet: Windows warns before running
> them and an antivirus may block them. See the [Code signing policy](docs/code-signing-policy.md).

**Download:** [releases](https://github.com/Qhawaq/qhagent/releases), with a guided installer for
Windows ([how it works](docs/windows-setup.md)). It needs a compatible server, which is not part of
this repository. On Linux, build from source.

## What works

| Component | Linux | Windows |
|---|---|---|
| Core: signed jobs, plugin isolation, audit, offline queue | Tested (Debian/Ubuntu) | Tested |
| Service | systemd | Native service, tested |
| Enrollment, certificate renewal, signed configuration, proxy | Tested | Enrollment and signed configuration tested on Windows 11 with a real server; renewal and proxy not yet |
| Installation with an activation code | `qhagent activate` | Guided or unattended setup |
| `inventory-software`: CycloneDX 1.6 SBOM with purl and CPE | dpkg, rpm, snap, flatpak | Registry, hotfixes, server roles (tested on Windows 11) |
| `inventory-hardware`: firmware, CPU microcode, disks, NICs, TPM | Tested | Tested on Windows 11 |
| `patch-os`: available updates, reboot state, diagnosis (read only) | apt tested; dnf supported, not validated | Windows Update, tested on Windows 11 |
| `patch-os-apply`: install updates, repair a broken update stack | apt tested; dnf not validated | Levels 1 and 2 tested on Windows 11; levels 3 and 4 not tested |
| `pkg`: install and remove applications | apt tested; dnf not validated | MSI and EXE, with https download, tested on Windows 11 |

Intended Windows targets are Windows 10 or later and Windows Server 2016 or later. CI runs
the system tests on Windows Server. macOS is not supported.

## Security model

| Threat | Mitigation |
|---|---|
| Compromised server commanding the hosts | Jobs are signed with Ed25519 keys that are not kept on the server. The agent only accepts the keys it trusts |
| Replayed, altered or misdirected job | The job id is stored before execution; the signature covers the exact payload bytes; the target must match `agent_id` |
| Unauthorized changes to the host | A mutating action runs only from a signed job **and** only if the host sets `allow_mutating = true` |
| Replaced or modified plugin | Signed manifest with the SHA-256 of the binary, checked again every time the plugin starts |
| Unwanted capabilities | Per-host allow list; read-only capabilities by default |
| Man in the middle | Mutual TLS that trusts only the configured CA, never the system roots |
| Erased traces | Hash-chained audit log (`qhagent audit-verify`) |
| Network outage | Atomic local queue, sent when the server is reachable again |

On Windows, plugins declared as `user` run with a **write-restricted token**: all privileges removed,
and writes refused by the system except in a private temporary directory. They can still read what the
service can read, which an inventory needs: this protects the integrity of the host, not the
confidentiality of its data. Plugins declared as `elevated` run as the service account. Files of the
agent that ordinary users could change are refused, on both systems.

## Layout

```
crates/qhagent          the agent core
crates/qhctl            operator tool: keys, plugin and job signing
crates/qh-protocol      shared types: IPC, manifests, jobs, reports, configuration
crates/qh-plugin-sdk    SDK for writing plugins
crates/qh-bom           CycloneDX model used by the inventory plugins
crates/qh-patch         update scan and diagnosis, shared by the patch plugins
crates/qh-winsec        Windows access control: checks and protects the files of the agent
plugins/                the plugins
packaging/              systemd unit and install script (Linux), installer (Windows)
examples/               agent.toml, pkg-policy.toml
scripts/, tests/        end-to-end tests and mock server
docs/                   plugin and protocol reference
```

The management server is not part of this repository. The agent also works offline: results stay in
the local queue and signed jobs can be applied from a file.

## Quick start (Linux)

```bash
cargo build --release --workspace
export PATH="$PWD/target/release:$PATH"
mkdir -p keys dist/plugins

# 1. Keys, on the operator's workstation. Never commit or copy the .key files to a host.
qhctl keygen keys/plugins
qhctl keygen keys/jobs

# 2. Sign a plugin
qhctl sign-plugin --key keys/plugins.key \
  --manifest plugins/qh-plugin-hello/packaging/hello.manifest.template.json \
  --binary linux=target/release/qh-plugin-hello --dir dist/plugins

# 3. Write agent.toml from the example, adding the two public keys
qhagent example-config > agent.toml
```

`packaging/linux/install.sh` installs the agent as a systemd service; the files it expects are listed
at the top of the script. Then, on the host:

```bash
qhagent -c /etc/qhagent/agent.toml plugins              # loaded and rejected plugins
qhagent -c /etc/qhagent/agent.toml invoke hello ping    # read-only action, run locally
qhagent -c /etc/qhagent/agent.toml audit-verify

# signed job, applied from a file
qhctl sign-job --key keys/jobs.key --agent pc01.site1 --plugin hello --action echo \
  --params '{"x":1}' --ttl 2h --out job.json
qhagent -c /etc/qhagent/agent.toml apply-job job.json
```

A plugin can also run without the core, for debugging:

```bash
target/release/qh-plugin-inventory-software --run collect > bom.json
```

## Windows service

Put `qhagent.exe` and the signed plugins in `C:\Program Files\qhagent` and `C:\Program
Files\qhagent\plugins`, the configuration in `C:\ProgramData\qhagent\agent.toml`, then from an
administrator prompt:

```powershell
qhagent service install --start    # automatic start, account SYSTEM; closes the configuration directory to users
qhagent service status             # state, account, log file
qhagent service stop
qhagent service uninstall          # configuration, key and logs stay
```

The log is `C:\ProgramData\qhagent\logs\qhagent.log` (5 MB, four old files kept).

## Activation code

A server can pack all a new host needs in one text to paste. On Windows the installer asks for it; on
Linux, once the program and the plugins are installed:

```bash
sudo qhagent activate --code-file code.txt     # writes /etc/qhagent
sudo systemctl enable --now qhagent
qhagent status                                 # what it is doing, in plain words
```

`qhctl activation-code` builds a code by hand. See [Windows installer](docs/windows-setup.md).

## Enrollment

With a server, a new host needs only its `agent_id`, the server address, the CA certificate and a
one-time token. The agent generates its private key **on the host**, where it stays, sends a
certificate request and waits until an operator signs it. Renewal follows the same path: the new
certificate is used on trial and the old one is restored if no heartbeat succeeds.

## Code signing policy

Windows releases will be signed through the SignPath Foundation once the application is accepted: what
is signed, by whom and how it is approved is in the [Code signing policy](docs/code-signing-policy.md).

## Privacy

The agent sends data only to the server named in the activation code, never to the authors. The full
list is in the [Privacy policy](docs/privacy.md).

## Tests

```bash
cargo test --workspace
sudo scripts/e2e.sh                     # Linux end-to-end, core and plugins
sudo env QH_PKG=1 scripts/e2e.sh        # adds the pkg plugin, with local signed apt repositories
sudo env QH_FAULTS=1 scripts/e2e.sh     # breaks and repairs the package manager: use a disposable VM
sudo env QH_INSTALL=1 scripts/e2e.sh    # really installs security updates: use a disposable VM
```

On Windows, from an elevated prompt after `cargo build --release --workspace`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test-windows.ps1
```

The optional switches `-Faults`, `-Reset`, `-Install` and `-Pkg` change the system.
`scripts\test-windows-service.ps1` installs the service in directories of its own, tests it and removes
everything; it refuses to run where the qhagent service already exists.

## Documentation

- [Windows installer](docs/windows-setup.md)
- [Plugins](docs/plugins.md)
- [Protocol and writing a plugin](docs/protocol.md)
- [Releasing](docs/releasing.md)
- [Security policy](SECURITY.md)

## License and authors

Apache License 2.0, see [LICENSE](LICENSE).
Co-authored by **Mariano Mancini (Qhawaq)** and **Claude (Anthropic)**.
