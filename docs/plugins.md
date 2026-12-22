# Plugins

Mutating actions run only from a signed job, on a host with `allow_mutating = true` and with the
required capabilities listed in `plugins.allowed_capabilities`.

## inventory-software

`collect` (read only) returns a CycloneDX 1.6 SBOM.

| System | Sources |
|---|---|
| Debian, Ubuntu | dpkg status file, snap, flatpak |
| RHEL-like, SUSE, Fedora | rpm, snap, flatpak |
| Windows | Uninstall registry keys (machine and loaded user profiles), hotfixes, server roles |

- `metadata.component` is the machine; the operating system is a component with the `syft:distro:*`
  properties, so that Grype and Syft recognize the distribution.
- The `cpe` field is filled **only** by curated rules. Generic guesses go in the `qh:cpe-candidate`
  property, because a wrong CPE produces false positives.
- Not included: programs of Windows users who are not logged on, Appx/MSIX apps, pip and npm packages.

## inventory-hardware

`collect` (read only) returns a CycloneDX 1.6 document with machine, firmware, CPU (signature and
microcode), memory, disks with firmware version, network cards and TPM. Placeholder SMBIOS values such
as "To Be Filled By O.E.M." are reported as absent. On Linux the serial number needs root; without it
the value is listed under `qh:hw:restricted`.

## patch-os

- `scan`: available updates, which ones are security updates, whether a reboot is pending.
- `diagnose`: finds what is wrong with the update stack and the repair level that would fix it.

Both are read only. The plugin never refreshes package metadata on Linux: it reports how old the
metadata is, and `stale` means that "0 updates" proves nothing. `security: null` means that the source
does not say, not that the update is unrelated to security.

## patch-os-apply

Actions `install` and `repair`, both mutating. Repair escalates one level at a time and diagnoses again
after each one. The default maximum is level 2; levels 3 and 4 run only if the job asks for them.

| Level | apt | dnf | Windows |
|---|---|---|---|
| 1 | finish interrupted dpkg, fix dependencies, refresh | clean and rebuild the cache | enable and start the update services, clear BITS jobs |
| 2 | rebuild the package lists, with a backup | rebuild the rpm database, with a backup | reset the Windows Update components, old folders renamed |
| 3 | reinstall damaged packages | remove duplicates | `Repair-WindowsImage` and `sfc` |
| 4 | – | – | in-place reinstall from an ISO whose SHA-256 is in the job (experimental) |

It never kills a running package manager and never reboots unless the job sets
`"reboot": "if-required"`. After an installation every item is verified against the real state of the
host, not only the exit code.

## pkg

Actions `install` and `remove`, both mutating. The transaction is simulated first and refused if it
breaks a rule: package origin not allowed (dependencies included), protected package, unrequested
removals, downgrade. Use `"dry_run": true` to read the plan before the real job.

The host decides what is allowed in `pkg-policy.toml` (see
[`examples/pkg-policy.toml`](../examples/pkg-policy.toml)). Without that file nothing is installed.

On Windows a job carries the installer location, its SHA-256 and a detection rule. The hash is checked
again just before execution, and the outcome is decided by the detection rule. MSIX is not supported.

```json
{ "packages": [ { "name": "7zip", "version": "24.09",
    "installer": { "url": "https://repo.example.lan/win/7z2409-x64.msi", "sha256": "<64 hex>", "kind": "msi" },
    "detect": { "type": "msi-product-code", "code": "{23170F69-40C1-2702-2409-000001000000}" } } ] }
```

Parameter types for all plugins are in `crates/qh-protocol/src/patch.rs` and `pkg.rs`.
