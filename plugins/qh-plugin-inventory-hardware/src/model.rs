//! OS-independent hardware model and its CycloneDX 1.6 rendering.
//!
//! Both collectors (Linux sysfs/procfs, Windows CIM) fill `HwInfo`; everything that can be
//! wrong in interesting ways (SMBIOS placeholder strings, virtualization detection, CPU
//! signature, chassis classes, bom-ref uniqueness) lives here and is unit-tested on every OS.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use qh_bom::{Bom, Component, Metadata, Org, Property, Tools, prop};

#[derive(Debug, Default, Clone)]
pub struct System {
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub version: Option<String>,
    pub family: Option<String>,
    pub sku: Option<String>,
    pub serial: Option<String>,
    pub uuid: Option<String>,
    pub chassis_type: Option<u8>,
    pub asset_tag: Option<String>,
    pub board_vendor: Option<String>,
    pub board_model: Option<String>,
    pub board_version: Option<String>,
    pub board_serial: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Firmware {
    pub vendor: Option<String>,
    pub version: Option<String>,
    /// ISO date (YYYY-MM-DD)
    pub date: Option<String>,
    /// SMBIOS "BIOS release" major.minor
    pub release: Option<String>,
    /// "uefi" | "bios"
    pub mode: Option<&'static str>,
    pub secure_boot: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cpu {
    pub name: String,
    pub vendor: Option<String>,
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
    pub family: Option<u32>,
    pub model: Option<u32>,
    pub stepping: Option<u32>,
    /// "0x433", same notation on Linux and Windows
    pub microcode: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct MemModule {
    pub locator: Option<String>,
    pub bank: Option<String>,
    pub size_bytes: u64,
    pub mtype: Option<String>,
    pub speed_mts: Option<u32>,
    pub manufacturer: Option<String>,
    pub part: Option<String>,
    pub serial: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Disk {
    /// OS device name: sda, nvme0n1 / Windows disk number
    pub dev: String,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub size_bytes: u64,
    /// "ssd" | "hdd" | "scm"
    pub media: Option<&'static str>,
    pub bus: Option<String>,
    pub removable: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Nic {
    pub ifname: String,
    pub mac: String,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub driver: Option<String>,
    /// "8086:15bc"
    pub pci_id: Option<String>,
    pub speed_mbps: Option<u64>,
    pub wireless: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Tpm {
    /// "2.0", "1.2"
    pub spec: Option<String>,
    pub manufacturer: Option<String>,
    pub firmware: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct HwInfo {
    pub system: System,
    pub firmware: Firmware,
    pub cpus: Vec<Cpu>,
    /// Memory usable by the OS (MemTotal / TotalPhysicalMemory)
    pub memory_bytes: Option<u64>,
    pub modules: Vec<MemModule>,
    pub disks: Vec<Disk>,
    pub nics: Vec<Nic>,
    pub tpm: Option<Tpm>,
    /// Linux /sys/devices/system/cpu/vulnerabilities: (name, kernel status line)
    pub cpu_vulns: Vec<(String, String)>,
    /// CPUID "hypervisor" bit (Linux only; on Windows it is set on bare metal with VBS)
    pub hypervisor_flag: bool,
    /// Built-in system battery (not a UPS, not a wireless mouse): corrects firmware that
    /// declares a laptop as "Desktop" or leaves the chassis type unknown.
    pub internal_battery: bool,
    /// Fields present on the machine but unreadable with the plugin's privileges
    pub restricted: Vec<String>,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------------ cleaning

/// Strings firmware vendors leave in SMBIOS instead of real data. Reporting them as
/// serials would merge unrelated machines on the server, so they become "absent".
const PLACEHOLDERS: &[&str] = &[
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "system serial number",
    "system manufacturer",
    "system product name",
    "system version",
    "system sku",
    "chassis serial number",
    "chassis manufacture",
    "chassis version",
    "base board serial number",
    "base board manufacturer",
    "base board product name",
    "type1productconfigid",
    "type2 - board serial number",
    "not specified",
    "not available",
    "not applicable",
    "not present",
    "unknown",
    "none",
    "n/a",
    "na",
    "invalid",
    "empty",
    "oem",
    "o.e.m.",
    "x.x",
    "sku",
    "0123456789",
    "123456789",
    "1234567890",
    "serial number",
    "serialnumber",
    "dummy",
    "0",
];

/// Trim (also NULs and padding from fixed-width SCSI fields), collapse inner whitespace,
/// drop placeholders. `None` = absent or meaningless.
pub fn clean(s: &str) -> Option<String> {
    let t = s
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if t.is_empty() || PLACEHOLDERS.contains(&t.to_lowercase().as_str()) {
        return None;
    }
    // "0000000", "FFFFFFFF", "........" — one repeated character, at least twice: a single
    // character is a value (chassis type "3", version "1"); a lone "0" is in PLACEHOLDERS
    let sig: Vec<char> = t
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let mut ch = sig.iter().copied();
    if sig.len() >= 2
        && let Some(first) = ch.next()
        && !first.is_alphabetic()
        && ch.all(|c| c.eq_ignore_ascii_case(&first))
    {
        return None;
    }
    if t.chars().all(|c| c == 'F' || c == 'f' || c == '-') {
        return None;
    }
    Some(t)
}

pub fn clean_opt(s: Option<&str>) -> Option<String> {
    s.and_then(clean)
}

/// SMBIOS UUID, lowercase. All-0, all-F and the well-known "03000200-0400-0500-0006-000700080009"
/// (shipped by countless boards) are not identifiers.
pub fn clean_uuid(s: &str) -> Option<String> {
    let u = s.trim().to_ascii_lowercase();
    let hex: String = u.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if hex.chars().all(|c| c == '0')
        || hex.chars().all(|c| c == 'f')
        || u == "03000200-0400-0500-0006-000700080009"
    {
        return None;
    }
    Some(u)
}

/// "MM/DD/YYYY" (Linux bios_date) → "YYYY-MM-DD"; ISO passes through.
pub fn iso_date(s: &str) -> Option<String> {
    let s = s.trim();
    let p: Vec<&str> = s.split('/').collect();
    if p.len() == 3 {
        let (m, d, y) = (p[0].parse::<u32>().ok()?, p[1].parse::<u32>().ok()?, p[2]);
        let y: u32 = match y.len() {
            4 => y.parse().ok()?,
            2 => 2000 + y.parse::<u32>().ok()?,
            _ => return None,
        };
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        return Some(format!("{y:04}-{m:02}-{d:02}"));
    }
    (s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-').then(|| s.to_string())
}

pub fn norm_mac(s: &str) -> Option<String> {
    let hex: String = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 12 || hex.chars().all(|c| c == '0') {
        return None;
    }
    Some(
        hex.as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn cpu_vendor(raw: &str) -> Option<String> {
    match raw.trim() {
        "GenuineIntel" => Some("Intel".into()),
        "AuthenticAMD" => Some("AMD".into()),
        "HygonGenuine" => Some("Hygon".into()),
        "CentaurHauls" | "Shanghai" => Some("Zhaoxin".into()),
        other => clean(other),
    }
}

/// Intel/AMD notation used in microcode release notes and advisories: "06-9a-03".
pub fn cpu_signature(c: &Cpu) -> Option<String> {
    Some(format!(
        "{:02x}-{:02x}-{:02x}",
        c.family?, c.model?, c.stepping?
    ))
}

/// TCG vendor id: 4 ASCII bytes ("IFX\0" = Infineon).
pub fn tpm_vendor(id: u32) -> String {
    let ascii: String = id
        .to_be_bytes()
        .iter()
        .filter(|b| b.is_ascii_graphic())
        .map(|b| *b as char)
        .collect();
    match ascii.as_str() {
        "IFX" => "Infineon".into(),
        "STM" => "STMicroelectronics".into(),
        "NTC" => "Nuvoton".into(),
        "INTC" => "Intel".into(),
        "AMD" => "AMD".into(),
        "MSFT" => "Microsoft".into(),
        "NTZ" => "Nationz".into(),
        "ATML" => "Atmel".into(),
        "BRCM" => "Broadcom".into(),
        "QCOM" => "Qualcomm".into(),
        _ => ascii,
    }
}

// ------------------------------------------------------------------ classification

/// SMBIOS 3.x chassis types (DSP0134 7.4.1).
pub fn chassis_name(t: u8) -> &'static str {
    match t {
        1 => "Other",
        2 => "Unknown",
        3 => "Desktop",
        4 => "Low Profile Desktop",
        5 => "Pizza Box",
        6 => "Mini Tower",
        7 => "Tower",
        8 => "Portable",
        9 => "Laptop",
        10 => "Notebook",
        11 => "Hand Held",
        12 => "Docking Station",
        13 => "All in One",
        14 => "Sub Notebook",
        15 => "Space-saving",
        16 => "Lunch Box",
        17 => "Main Server Chassis",
        18 => "Expansion Chassis",
        19 => "SubChassis",
        20 => "Bus Expansion Chassis",
        21 => "Peripheral Chassis",
        22 => "RAID Chassis",
        23 => "Rack Mount Chassis",
        24 => "Sealed-case PC",
        25 => "Multi-system chassis",
        26 => "Compact PCI",
        27 => "Advanced TCA",
        28 => "Blade",
        29 => "Blade Enclosure",
        30 => "Tablet",
        31 => "Convertible",
        32 => "Detachable",
        33 => "IoT Gateway",
        34 => "Embedded PC",
        35 => "Mini PC",
        36 => "Stick PC",
        _ => "Unknown",
    }
}

/// Coarse class for the report (exposure and patch windows differ by class), and where it
/// came from: "chassis" (SMBIOS as declared), "battery" (corrected), "hypervisor".
pub fn form_factor(
    chassis: Option<u8>,
    hypervisor: Option<&str>,
    battery: bool,
) -> (&'static str, &'static str) {
    if hypervisor.is_some() {
        return ("virtual", "hypervisor");
    }
    let declared = chassis_class(chassis);
    // Many consumer laptops ship SMBIOS chassis type 3 (Desktop), 1 (Other) or 2 (Unknown).
    // A built-in battery overrides only those; server/embedded types are left alone.
    if battery && matches!(declared, "desktop" | "unknown") {
        return ("laptop", "battery");
    }
    (declared, "chassis")
}

fn chassis_class(chassis: Option<u8>) -> &'static str {
    match chassis {
        Some(17 | 22 | 23 | 25 | 28 | 29) => "server",
        Some(8 | 9 | 10 | 14 | 30 | 31 | 32) => "laptop",
        Some(3..=7 | 13 | 15 | 16 | 24 | 35 | 36) => "desktop",
        Some(26 | 27 | 33 | 34) => "embedded",
        _ => "unknown",
    }
}

/// Hypervisor from SMBIOS vendor/model strings. Proxmox VE guests report "QEMU" /
/// "Standard PC (Q35 + ICH9, 2009)". The CPUID flag alone only says "some hypervisor".
pub fn detect_hypervisor(s: &System, cpuid_flag: bool) -> Option<&'static str> {
    let v = format!(
        "{} | {} | {}",
        s.vendor.as_deref().unwrap_or(""),
        s.model.as_deref().unwrap_or(""),
        s.board_vendor.as_deref().unwrap_or("")
    )
    .to_lowercase();
    let rules: &[(&str, &str)] = &[
        ("vmware", "vmware"),
        ("virtualbox", "virtualbox"),
        ("innotek", "virtualbox"),
        ("qemu", "kvm"),
        ("kvm", "kvm"),
        ("standard pc (", "kvm"),
        ("bochs", "bochs"),
        ("parallels", "parallels"),
        ("xen", "xen"),
        ("hvm domu", "xen"),
        ("amazon ec2", "aws"),
        ("google compute engine", "gce"),
        ("openstack", "openstack"),
        ("bhyve", "bhyve"),
        ("apple virtualization", "apple"),
    ];
    if let Some((_, h)) = rules.iter().find(|(k, _)| v.contains(k)) {
        return Some(h);
    }
    if v.contains("microsoft corporation") && v.contains("virtual machine") {
        return Some("hyper-v");
    }
    cpuid_flag.then_some("unknown")
}

// ------------------------------------------------------------------ BOM

fn opt_prop(out: &mut Vec<Property>, name: &str, v: &Option<String>) {
    if let Some(v) = v {
        out.push(prop(name, v.as_str()));
    }
}

fn org(v: &Option<String>) -> Option<Org> {
    v.as_ref().map(|n| Org { name: n.clone() })
}

/// Make every bom-ref unique (a BOM with duplicate refs is invalid): "x", "x~2", "x~3"...
fn uniq_refs(comps: &mut [Component]) {
    let mut seen = std::collections::HashMap::<String, u32>::new();
    for c in comps.iter_mut() {
        let n = seen.entry(c.bom_ref.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            c.bom_ref = format!("{}~{}", c.bom_ref, n);
        }
    }
}

pub fn ref_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-._:".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub struct BomInput<'a> {
    pub hostname: &'a str,
    pub agent_id: &'a str,
    pub arch: &'a str,
    pub os: &'a str,
    pub tool_version: &'a str,
    pub timestamp: String,
    pub serial_number: String,
    pub elapsed_ms: u128,
}

pub fn to_bom(hw: &HwInfo, inp: &BomInput) -> Bom {
    let s = &hw.system;
    let hyper = detect_hypervisor(s, hw.hypervisor_flag);

    // ---- the machine: metadata.component, same bom-ref as the software BOM
    let mut dev = Component::new(
        "device",
        format!("host:{}", inp.hostname),
        inp.hostname.to_string(),
    );
    dev.manufacturer = org(&s.vendor);
    dev.description = match (&s.vendor, &s.model) {
        (Some(v), Some(m)) => Some(format!("{v} {m}")),
        (None, Some(m)) => Some(m.clone()),
        _ => None,
    };
    let p = &mut dev.properties;
    p.push(prop("qh:hostname", inp.hostname));
    p.push(prop("qh:arch", inp.arch));
    p.push(prop("qh:os-family", inp.os));
    opt_prop(p, "qh:hw:vendor", &s.vendor);
    opt_prop(p, "qh:hw:model", &s.model);
    opt_prop(p, "qh:hw:version", &s.version);
    opt_prop(p, "qh:hw:family", &s.family);
    opt_prop(p, "qh:hw:sku", &s.sku);
    opt_prop(p, "qh:hw:serial", &s.serial);
    opt_prop(p, "qh:hw:uuid", &s.uuid);
    if let Some(t) = s.chassis_type {
        p.push(prop("qh:hw:chassis-type", chassis_name(t)));
        p.push(prop("qh:hw:chassis-type-id", t.to_string()));
    }
    let (form, form_src) = form_factor(s.chassis_type, hyper, hw.internal_battery);
    p.push(prop("qh:hw:form-factor", form));
    p.push(prop("qh:hw:form-factor-source", form_src));
    p.push(prop("qh:hw:battery", hw.internal_battery.to_string()));
    opt_prop(p, "qh:hw:asset-tag", &s.asset_tag);
    opt_prop(p, "qh:hw:board-vendor", &s.board_vendor);
    opt_prop(p, "qh:hw:board-model", &s.board_model);
    opt_prop(p, "qh:hw:board-version", &s.board_version);
    opt_prop(p, "qh:hw:board-serial", &s.board_serial);
    p.push(prop("qh:hw:virtual", hyper.is_some().to_string()));
    if let Some(h) = hyper {
        p.push(prop("qh:hw:hypervisor", h));
    }
    if let Some(m) = hw.memory_bytes {
        p.push(prop("qh:hw:memory-bytes", m.to_string()));
    }
    let installed: u64 = hw.modules.iter().map(|m| m.size_bytes).sum();
    if installed > 0 {
        p.push(prop("qh:hw:memory-installed-bytes", installed.to_string()));
    }
    if let Some(m) = hw.firmware.mode {
        p.push(prop("qh:hw:firmware-mode", m));
    }
    if let Some(sb) = hw.firmware.secure_boot {
        p.push(prop(
            "qh:hw:secure-boot",
            if sb { "enabled" } else { "disabled" },
        ));
    }
    let tpm_spec = hw.tpm.as_ref().and_then(|t| t.spec.clone());
    p.push(prop(
        "qh:hw:tpm",
        tpm_spec.as_deref().unwrap_or("absent").to_string(),
    ));
    let mut vulnerable = 0;
    for (k, v) in &hw.cpu_vulns {
        // "Mitigation: Enhanced IBRS; ...; BHI: Vulnerable" is a partial exposure: count it too
        if v.contains("Vulnerable") {
            vulnerable += 1;
        }
        p.push(prop(&format!("qh:cpu-vuln:{k}"), v.as_str()));
    }
    if !hw.cpu_vulns.is_empty() {
        p.push(prop("qh:cpu-vuln-vulnerable-count", vulnerable.to_string()));
    }

    // ---- parts
    let mut comps = Vec::new();
    let f = &hw.firmware;
    if f.version.is_some() || f.vendor.is_some() {
        let mut c = Component::new("firmware", "hw:firmware".into(), "system-firmware".into());
        c.version = f.version.clone();
        c.manufacturer = org(&f.vendor);
        c.publisher = f.vendor.clone();
        c.description = Some(
            match f.mode {
                Some("uefi") => "UEFI firmware",
                Some("bios") => "Legacy BIOS",
                _ => "System firmware",
            }
            .into(),
        );
        c.properties.push(prop("qh:hw:class", "firmware"));
        opt_prop(&mut c.properties, "qh:fw:date", &f.date);
        opt_prop(&mut c.properties, "qh:fw:release", &f.release);
        // the firmware belongs to this exact model: the server needs both to match advisories
        opt_prop(&mut c.properties, "qh:fw:for-model", &s.model);
        comps.push(c);
    }
    for (i, cpu) in hw.cpus.iter().enumerate() {
        let mut c = Component::new("device", format!("hw:cpu:{i}"), cpu.name.clone());
        c.manufacturer = org(&cpu.vendor);
        let p = &mut c.properties;
        p.push(prop("qh:hw:class", "cpu"));
        p.push(prop("qh:cpu:sockets", cpu.sockets.to_string()));
        p.push(prop("qh:cpu:cores", cpu.cores.to_string()));
        p.push(prop("qh:cpu:threads", cpu.threads.to_string()));
        for (k, v) in [
            ("qh:cpu:family", cpu.family),
            ("qh:cpu:model", cpu.model),
            ("qh:cpu:stepping", cpu.stepping),
        ] {
            if let Some(v) = v {
                p.push(prop(k, v.to_string()));
            }
        }
        opt_prop(p, "qh:cpu:signature", &cpu_signature(cpu));
        opt_prop(p, "qh:cpu:microcode", &cpu.microcode);
        comps.push(c);
    }
    for (i, m) in hw.modules.iter().enumerate() {
        let name = m.part.clone().unwrap_or_else(|| "memory-module".into());
        let mut c = Component::new("device", format!("hw:mem:{i}"), name);
        c.manufacturer = org(&m.manufacturer);
        let p = &mut c.properties;
        p.push(prop("qh:hw:class", "memory"));
        p.push(prop("qh:mem:size-bytes", m.size_bytes.to_string()));
        opt_prop(p, "qh:mem:locator", &m.locator);
        opt_prop(p, "qh:mem:bank", &m.bank);
        opt_prop(p, "qh:mem:type", &m.mtype);
        if let Some(sp) = m.speed_mts {
            p.push(prop("qh:mem:speed-mts", sp.to_string()));
        }
        opt_prop(p, "qh:hw:serial", &m.serial);
        comps.push(c);
    }
    for d in &hw.disks {
        let name = d.model.clone().unwrap_or_else(|| format!("disk {}", d.dev));
        let mut c = Component::new("device", format!("hw:disk:{}", ref_token(&d.dev)), name);
        c.manufacturer = org(&d.vendor);
        // disk firmware is what vendors patch (and what advisories name): use it as version
        c.version = d.firmware.clone();
        let p = &mut c.properties;
        p.push(prop("qh:hw:class", "disk"));
        p.push(prop("qh:disk:device", d.dev.as_str()));
        p.push(prop("qh:disk:size-bytes", d.size_bytes.to_string()));
        if let Some(m) = d.media {
            p.push(prop("qh:disk:media", m));
        }
        opt_prop(p, "qh:disk:bus", &d.bus);
        if d.removable {
            p.push(prop("qh:disk:removable", "true"));
        }
        opt_prop(p, "qh:hw:serial", &d.serial);
        comps.push(c);
    }
    for n in &hw.nics {
        let name = n.model.clone().unwrap_or_else(|| n.ifname.clone());
        let mut c = Component::new("device", format!("hw:nic:{}", n.mac), name);
        c.manufacturer = org(&n.vendor);
        let p = &mut c.properties;
        p.push(prop("qh:hw:class", "nic"));
        p.push(prop("qh:nic:interface", n.ifname.as_str()));
        p.push(prop("qh:nic:mac", n.mac.as_str()));
        opt_prop(p, "qh:nic:driver", &n.driver);
        opt_prop(p, "qh:nic:pci-id", &n.pci_id);
        if let Some(sp) = n.speed_mbps {
            p.push(prop("qh:nic:speed-mbps", sp.to_string()));
        }
        if n.wireless {
            p.push(prop("qh:nic:wireless", "true"));
        }
        comps.push(c);
    }
    if let Some(t) = &hw.tpm {
        let mut c = Component::new(
            "device",
            "hw:tpm".into(),
            format!("TPM {}", t.spec.as_deref().unwrap_or(""))
                .trim()
                .into(),
        );
        c.manufacturer = org(&t.manufacturer);
        // TPM firmware is the vulnerable part (ROCA CVE-2017-15361, TPM-Fail CVE-2019-11090...)
        c.version = t.firmware.clone();
        c.properties.push(prop("qh:hw:class", "tpm"));
        opt_prop(&mut c.properties, "qh:tpm:spec", &t.spec);
        comps.push(c);
    }
    uniq_refs(&mut comps);

    let mut meta = Vec::new();
    for w in &hw.warnings {
        meta.push(prop("qh:warning", w.as_str()));
    }
    if !hw.restricted.is_empty() {
        meta.push(prop("qh:hw:restricted", hw.restricted.join(",")));
    }
    meta.push(prop("qh:agent-id", inp.agent_id));
    meta.push(prop("qh:component-count", comps.len().to_string()));
    meta.push(prop("qh:collection-ms", inp.elapsed_ms.to_string()));

    let mut tool = Component::new(
        "application",
        "tool:qh-inventory-hardware".into(),
        "qh-plugin-inventory-hardware".into(),
    );
    tool.version = Some(inp.tool_version.into());
    tool.supplier = Some(Org {
        name: "Qhawaq".into(),
    });

    Bom {
        bom_format: "CycloneDX",
        spec_version: qh_bom::SPEC_VERSION,
        serial_number: inp.serial_number.clone(),
        version: 1,
        metadata: Metadata {
            timestamp: inp.timestamp.clone(),
            tools: Tools {
                components: vec![tool],
            },
            component: dev,
            properties: meta,
        },
        components: comps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_absent() {
        for s in [
            "To Be Filled By O.E.M.",
            "Default string",
            "System Serial Number",
            "  ",
            "0000000000",
            "FFFFFFFF",
            "........",
            "Not Specified",
            "0123456789",
            "\0\0",
        ] {
            assert_eq!(clean(s), None, "{s:?}");
        }
        assert_eq!(clean("  HPE  ").as_deref(), Some("HPE"));
        assert_eq!(
            clean("Samsung SSD 980 PRO 1TB   ").as_deref(),
            Some("Samsung SSD 980 PRO 1TB")
        );
        assert_eq!(clean("CZ2D1Z0ABC").as_deref(), Some("CZ2D1Z0ABC"));
        // a single repeated *letter* can be a legit (short) model; digits/symbols cannot
        assert_eq!(clean("AAA").as_deref(), Some("AAA"));
        // single characters are values (SMBIOS chassis type 3 = Desktop), except a lone "0"
        assert_eq!(clean("3").as_deref(), Some("3"));
        assert_eq!(clean("1").as_deref(), Some("1"));
        assert_eq!(clean("0"), None);
        assert_eq!(clean("00"), None);
        assert_eq!(
            clean("ProLiant DL380 Gen10").as_deref(),
            Some("ProLiant DL380 Gen10")
        );
    }

    #[test]
    fn uuids() {
        assert_eq!(clean_uuid("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(clean_uuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"), None);
        assert_eq!(clean_uuid("03000200-0400-0500-0006-000700080009"), None);
        assert_eq!(clean_uuid("garbage"), None);
        assert_eq!(
            clean_uuid("4C4C4544-0042-3510-8052-B4C04F4E3532").as_deref(),
            Some("4c4c4544-0042-3510-8052-b4c04f4e3532")
        );
    }

    #[test]
    fn dates_and_macs() {
        assert_eq!(iso_date("08/02/2024").as_deref(), Some("2024-08-02"));
        assert_eq!(iso_date("2024-08-02").as_deref(), Some("2024-08-02"));
        assert_eq!(iso_date("13/40/2024"), None);
        assert_eq!(
            norm_mac("00-1A-2B-3C-4D-5E").as_deref(),
            Some("00:1a:2b:3c:4d:5e")
        );
        assert_eq!(norm_mac("00:00:00:00:00:00"), None);
        assert_eq!(norm_mac("00:1a"), None);
    }

    #[test]
    fn hypervisors() {
        let sys = |v: &str, m: &str| System {
            vendor: clean(v),
            model: clean(m),
            ..Default::default()
        };
        assert_eq!(
            detect_hypervisor(&sys("QEMU", "Standard PC (Q35 + ICH9, 2009)"), true),
            Some("kvm")
        );
        assert_eq!(
            detect_hypervisor(&sys("VMware, Inc.", "VMware Virtual Platform"), false),
            Some("vmware")
        );
        assert_eq!(
            detect_hypervisor(&sys("Microsoft Corporation", "Virtual Machine"), false),
            Some("hyper-v")
        );
        // a Surface is Microsoft hardware, not a VM
        assert_eq!(
            detect_hypervisor(&sys("Microsoft Corporation", "Surface Pro 9"), false),
            None
        );
        assert_eq!(
            detect_hypervisor(&sys("HPE", "ProLiant DL380 Gen10"), false),
            None
        );
        assert_eq!(detect_hypervisor(&System::default(), true), Some("unknown"));
        assert_eq!(form_factor(Some(23), None, false), ("server", "chassis"));
        assert_eq!(form_factor(Some(10), None, false), ("laptop", "chassis"));
        assert_eq!(
            form_factor(Some(1), Some("kvm"), true),
            ("virtual", "hypervisor")
        );
        // Microtech CoreBook: firmware says Desktop (3), has a battery
        assert_eq!(form_factor(Some(3), None, true), ("laptop", "battery"));
        assert_eq!(form_factor(None, None, true), ("laptop", "battery"));
        assert_eq!(form_factor(Some(3), None, false), ("desktop", "chassis"));
        // a server never becomes a laptop (e.g. a battery-backed RAID or BMC reported oddly)
        assert_eq!(form_factor(Some(23), None, true), ("server", "chassis"));
        assert_eq!(form_factor(Some(34), None, true), ("embedded", "chassis"));
    }

    #[test]
    fn signature() {
        let c = Cpu {
            family: Some(6),
            model: Some(154),
            stepping: Some(3),
            ..Default::default()
        };
        assert_eq!(cpu_signature(&c).as_deref(), Some("06-9a-03"));
        assert_eq!(cpu_signature(&Cpu::default()), None);
    }

    #[test]
    fn refs_are_unique() {
        let mut v = vec![
            Component::new("device", "hw:nic:aa".into(), "a".into()),
            Component::new("device", "hw:nic:aa".into(), "b".into()),
            Component::new("device", "hw:nic:aa".into(), "c".into()),
        ];
        uniq_refs(&mut v);
        let r: Vec<_> = v.iter().map(|c| c.bom_ref.as_str()).collect();
        assert_eq!(r, ["hw:nic:aa", "hw:nic:aa~2", "hw:nic:aa~3"]);
    }
}
