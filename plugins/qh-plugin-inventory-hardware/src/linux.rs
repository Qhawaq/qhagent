//! Linux collector: only file reads under /sys, /proc and /run/udev (no external tools, no
//! exec), so it runs unprivileged. Every path is resolved under `Fs::root`, which lets the
//! unit tests run the real code on a fake sysfs tree.
//!
//! Unprivileged limits: DMI serials/UUID are root-only (0400) and are reported in
//! `qh:hw:restricted`; disk serials and memory modules come from the udev database, which is
//! world-readable (it is what `lsblk` and `udevadm` show to normal users).

use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub struct Fs {
    pub root: PathBuf,
}

pub enum Read {
    Ok(String),
    Absent,
    Denied,
}

impl Fs {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }
    pub fn read3(&self, rel: &str) -> Read {
        match std::fs::read(self.p(rel)) {
            Ok(b) => Read::Ok(String::from_utf8_lossy(&b).into_owned()),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Read::Denied,
            Err(_) => Read::Absent,
        }
    }
    /// Raw content (lossy UTF-8), `None` if missing/unreadable.
    pub fn raw(&self, rel: &str) -> Option<String> {
        match self.read3(rel) {
            Read::Ok(s) => Some(s),
            _ => None,
        }
    }
    /// Cleaned single value (placeholders → None).
    pub fn val(&self, rel: &str) -> Option<String> {
        self.raw(rel).and_then(|s| clean(&s))
    }
    pub fn num<T: std::str::FromStr>(&self, rel: &str) -> Option<T> {
        self.raw(rel)?.trim().parse().ok()
    }
    pub fn exists(&self, rel: &str) -> bool {
        self.p(rel).exists()
    }
    pub fn list(&self, rel: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.p(rel))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
    /// Basename of a symlink target (e.g. device/driver → "e1000e").
    pub fn link_name(&self, rel: &str) -> Option<String> {
        std::fs::read_link(self.p(rel))
            .ok()
            .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
    }
    pub fn canonical(&self, rel: &str) -> String {
        std::fs::canonicalize(self.p(rel))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

// ------------------------------------------------------------------ udev database

/// `/run/udev/data/<id>` → its `E:KEY=value` properties.
pub fn udev_props(fs: &Fs, id: &str) -> BTreeMap<String, String> {
    fs.raw(&format!("run/udev/data/{id}"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("E:"))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// ------------------------------------------------------------------ system / firmware

const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

pub fn system_and_firmware(fs: &Fs, hw: &mut HwInfo) {
    let dmi = "sys/class/dmi/id";
    if fs.exists(dmi) {
        let mut get = |f: &str| -> Option<String> {
            match fs.read3(&format!("{dmi}/{f}")) {
                Read::Ok(s) => clean(&s),
                Read::Denied => {
                    hw.restricted.push(f.to_string());
                    None
                }
                Read::Absent => None,
            }
        };
        let s = System {
            vendor: get("sys_vendor"),
            model: get("product_name"),
            version: get("product_version"),
            family: get("product_family"),
            sku: get("product_sku"),
            serial: get("product_serial"),
            uuid: get("product_uuid").and_then(|u| clean_uuid(&u)),
            chassis_type: get("chassis_type").and_then(|t| t.parse().ok()),
            asset_tag: get("chassis_asset_tag"),
            board_vendor: get("board_vendor"),
            board_model: get("board_name"),
            board_version: get("board_version"),
            board_serial: get("board_serial"),
        };
        let f = Firmware {
            vendor: get("bios_vendor"),
            version: get("bios_version"),
            date: get("bios_date").and_then(|d| iso_date(&d)),
            release: get("bios_release"),
            ..Default::default()
        };
        hw.system = s;
        hw.firmware = f;
    } else {
        // ARM boards (Raspberry Pi, Rockchip...): no SMBIOS, the device tree describes the board
        let dt = "sys/firmware/devicetree/base";
        let model = fs.val(&format!("{dt}/model"));
        let compat = fs.raw(&format!("{dt}/compatible")).unwrap_or_default();
        let vendor = compat
            .split('\0')
            .next()
            .and_then(|c| c.split_once(','))
            .and_then(|(v, _)| clean(v));
        let serial = fs.val(&format!("{dt}/serial-number")).or_else(|| {
            fs.raw("proc/cpuinfo")?
                .lines()
                .find_map(|l| l.strip_prefix("Serial"))
                .and_then(|l| l.split_once(':'))
                .and_then(|(_, v)| clean(v))
        });
        if model.is_some() {
            hw.system = System {
                vendor,
                model,
                serial,
                ..Default::default()
            };
        } else {
            hw.warnings
                .push("no SMBIOS (/sys/class/dmi/id) and no device tree model".into());
        }
    }
    if fs.exists("sys/firmware/efi") {
        hw.firmware.mode = Some("uefi");
        // efivar = 4 bytes of attributes + 1 byte value
        hw.firmware.secure_boot =
            std::fs::read(fs.p(&format!("sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL}")))
                .ok()
                .and_then(|b| b.get(4).map(|v| *v == 1));
    } else if fs.exists("sys/class/dmi/id") {
        hw.firmware.mode = Some("bios");
    }
}

// ------------------------------------------------------------------ CPU

fn arm_part(implementer: u32, part: u32) -> Option<&'static str> {
    if implementer != 0x41 {
        return None;
    }
    Some(match part {
        0xd03 => "Cortex-A53",
        0xd04 => "Cortex-A35",
        0xd05 => "Cortex-A55",
        0xd07 => "Cortex-A57",
        0xd08 => "Cortex-A72",
        0xd09 => "Cortex-A73",
        0xd0a => "Cortex-A75",
        0xd0b => "Cortex-A76",
        0xd0c => "Neoverse-N1",
        0xd0d => "Cortex-A77",
        0xd40 => "Neoverse-V1",
        0xd41 => "Cortex-A78",
        0xd44 => "Cortex-X1",
        0xd46 => "Cortex-A510",
        0xd47 => "Cortex-A710",
        0xd48 => "Cortex-X2",
        0xd49 => "Neoverse-N2",
        0xd4d => "Cortex-A715",
        0xd4e => "Cortex-X3",
        0xd4f => "Neoverse-V2",
        0xd80 => "Cortex-A520",
        0xd81 => "Cortex-A720",
        0xd82 => "Cortex-X4",
        _ => return None,
    })
}

fn arm_vendor(implementer: u32) -> Option<&'static str> {
    Some(match implementer {
        0x41 => "ARM",
        0x42 => "Broadcom",
        0x46 => "Fujitsu",
        0x48 => "HiSilicon",
        0x4e => "NVIDIA",
        0x51 => "Qualcomm",
        0x61 => "Apple",
        0xc0 => "Ampere",
        _ => return None,
    })
}

fn hex_or_dec(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// /proc/cpuinfo → one `Cpu` per distinct model (big.LITTLE SoCs give two), plus the
/// CPUID hypervisor flag.
pub fn parse_cpuinfo(text: &str) -> (Vec<Cpu>, bool) {
    #[derive(Default)]
    struct G {
        cpu: Cpu,
        sockets: BTreeSet<String>,
        cores: BTreeSet<(String, String)>,
        threads: u32,
    }
    let mut groups: BTreeMap<String, G> = BTreeMap::new();
    let mut order: Vec<String> = vec![];
    let mut hyper = false;
    for block in text.split("\n\n") {
        let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
        for l in block.lines() {
            if let Some((k, v)) = l.split_once(':') {
                kv.insert(k.trim(), v.trim());
            }
        }
        if !kv.contains_key("processor")
            || kv
                .get("processor")
                .and_then(|p| p.parse::<u32>().ok())
                .is_none()
        {
            continue; // trailer blocks ("Hardware", "Serial" on 32-bit ARM)
        }
        if kv
            .get("flags")
            .is_some_and(|f| f.split_whitespace().any(|x| x == "hypervisor"))
        {
            hyper = true;
        }
        let imp = kv.get("CPU implementer").and_then(|v| hex_or_dec(v));
        let part = kv.get("CPU part").and_then(|v| hex_or_dec(v));
        let name = kv
            .get("model name")
            .and_then(|v| clean(v))
            .or_else(|| match (imp, part) {
                (Some(i), Some(p)) => Some(
                    arm_part(i, p)
                        .map(|n| format!("ARM {n}"))
                        .unwrap_or_else(|| format!("CPU implementer {i:#x} part {p:#x}")),
                ),
                _ => None,
            })
            .unwrap_or_else(|| "unknown CPU".into());
        let g = groups.entry(name.clone()).or_insert_with(|| {
            order.push(name.clone());
            let vendor = kv
                .get("vendor_id")
                .and_then(|v| cpu_vendor(v))
                .or_else(|| imp.and_then(arm_vendor).map(str::to_string));
            G {
                cpu: Cpu {
                    name: name.clone(),
                    vendor,
                    family: kv.get("cpu family").and_then(|v| v.parse().ok()),
                    model: kv.get("model").and_then(|v| v.parse().ok()),
                    stepping: kv.get("stepping").and_then(|v| v.parse().ok()),
                    microcode: kv
                        .get("microcode")
                        .and_then(|v| hex_or_dec(v))
                        .map(|m| format!("{m:#x}")),
                    ..Default::default()
                },
                ..Default::default()
            }
        });
        g.threads += 1;
        let phys = kv.get("physical id").unwrap_or(&"0").to_string();
        g.sockets.insert(phys.clone());
        match kv.get("core id") {
            Some(c) => {
                g.cores.insert((phys, c.to_string()));
            }
            // no SMT topology exported (ARM): one core per logical CPU
            None => {
                g.cores.insert((phys, kv["processor"].to_string()));
            }
        }
    }
    let cpus = order
        .into_iter()
        .map(|n| {
            let g = groups.remove(&n).unwrap();
            Cpu {
                sockets: g.sockets.len() as u32,
                cores: g.cores.len() as u32,
                threads: g.threads,
                ..g.cpu
            }
        })
        .collect();
    (cpus, hyper)
}

pub fn cpu(fs: &Fs, hw: &mut HwInfo) {
    match fs.raw("proc/cpuinfo") {
        Some(t) => {
            let (c, h) = parse_cpuinfo(&t);
            hw.cpus = c;
            hw.hypervisor_flag = h;
        }
        None => hw.warnings.push("cannot read /proc/cpuinfo".into()),
    }
    let vd = "sys/devices/system/cpu/vulnerabilities";
    for n in fs.list(vd) {
        if let Some(v) = fs.raw(&format!("{vd}/{n}")) {
            hw.cpu_vulns.push((n, v.trim().to_string()));
        }
    }
}

// ------------------------------------------------------------------ memory

pub fn parse_meminfo_total(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .map(|kib| kib * 1024)
}

/// Memory modules from systemd-udev's `dmi_memory_id` builtin (SMBIOS type 17, world-readable).
pub fn memory_modules(props: &BTreeMap<String, String>) -> Vec<MemModule> {
    let mut out = vec![];
    for i in 0..256 {
        let g = |k: &str| props.get(&format!("MEMORY_DEVICE_{i}_{k}"));
        let Some(size) = g("SIZE").and_then(|s| s.parse::<u64>().ok()) else {
            if g("PRESENT").is_none() && g("LOCATOR").is_none() && i > 0 {
                break;
            }
            continue;
        };
        if g("PRESENT").map(String::as_str) == Some("0") || size == 0 {
            continue;
        }
        out.push(MemModule {
            locator: clean_opt(g("LOCATOR").map(String::as_str)),
            bank: clean_opt(g("BANK_LOCATOR").map(String::as_str)),
            size_bytes: size,
            mtype: clean_opt(g("TYPE").map(String::as_str)),
            speed_mts: g("CONFIGURED_SPEED_MTS")
                .or(g("SPEED_MTS"))
                .and_then(|s| s.parse().ok()),
            manufacturer: clean_opt(g("MANUFACTURER").map(String::as_str)),
            part: clean_opt(g("PART_NUMBER").map(String::as_str)),
            serial: clean_opt(g("SERIAL_NUMBER").map(String::as_str)),
        });
    }
    out
}

pub fn memory(fs: &Fs, hw: &mut HwInfo) {
    hw.memory_bytes = fs.raw("proc/meminfo").and_then(|t| parse_meminfo_total(&t));
    hw.modules = memory_modules(&udev_props(fs, "+dmi:id"));
}

// ------------------------------------------------------------------ disks

/// Physical block devices: those with a `device` link, a non-zero size, not optical/loop/
/// device-mapper (dm, md, loop, zram have no `device` link anyway).
pub fn disks(fs: &Fs) -> Vec<Disk> {
    let mut out = vec![];
    for name in fs.list("sys/block") {
        let b = format!("sys/block/{name}");
        if !fs.exists(&format!("{b}/device")) || name.starts_with("sr") || name.starts_with("fd") {
            continue;
        }
        let size = fs.num::<u64>(&format!("{b}/size")).unwrap_or(0) * 512;
        if size == 0 {
            continue; // empty card reader slot
        }
        let dev = fs.raw(&format!("{b}/dev")).unwrap_or_default();
        let udev = udev_props(fs, &format!("b{}", dev.trim()));
        let u = |k: &str| udev.get(k).and_then(|v| clean(v));
        let path = fs.canonical(&b);
        let d = |f: &str| fs.val(&format!("{b}/device/{f}"));

        let bus = if name.starts_with("nvme") {
            Some("nvme".to_string())
        } else if name.starts_with("mmcblk") {
            Some("mmc".to_string())
        } else if name.starts_with("vd") || path.contains("/virtio") {
            Some("virtio".to_string())
        } else if path.contains("/usb") {
            Some("usb".to_string())
        } else if path.contains("/ata") {
            Some("sata".to_string())
        } else {
            u("ID_BUS")
        };
        let rotational = fs.num::<u8>(&format!("{b}/queue/rotational"));
        let media = match (rotational, bus.as_deref()) {
            (_, Some("virtio")) => None, // the guest cannot know
            (Some(1), _) => Some("hdd"),
            (Some(0), _) => Some("ssd"),
            _ => None,
        };
        // SCSI vendor of every SATA disk is the literal "ATA": not a manufacturer
        let vendor = d("vendor")
            .filter(|v| v != "ATA")
            .or_else(|| u("ID_VENDOR").filter(|v| v != "ATA"));
        let model = d("model")
            .or_else(|| d("name"))
            .or_else(|| u("ID_MODEL").map(|m| m.replace('_', " ")));
        let serial = d("serial")
            .or_else(|| fs.val(&format!("{b}/serial"))) // virtio-blk
            .or_else(|| u("ID_SERIAL_SHORT"));
        let firmware = d("firmware_rev")
            .or_else(|| d("rev"))
            .or_else(|| d("fwrev"))
            .or_else(|| u("ID_REVISION"));
        out.push(Disk {
            dev: name.clone(),
            model,
            vendor,
            serial,
            firmware,
            size_bytes: size,
            media,
            bus,
            removable: fs.num::<u8>(&format!("{b}/removable")) == Some(1),
        });
    }
    out
}

// ------------------------------------------------------------------ network

pub fn nics(fs: &Fs) -> Vec<Nic> {
    let mut out = vec![];
    for ifname in fs.list("sys/class/net") {
        let n = format!("sys/class/net/{ifname}");
        if !fs.exists(&format!("{n}/device")) {
            continue; // virtual: lo, bridges, bonds, veth, tun, wireguard...
        }
        // a bond slave's `address` is the bond's MAC: the burned-in one is perm_hwaddr
        let Some(mac) = fs
            .raw(&format!("{n}/bonding_slave/perm_hwaddr"))
            .or_else(|| fs.raw(&format!("{n}/address")))
            .and_then(|m| norm_mac(&m))
        else {
            continue;
        };
        let ifindex = fs.raw(&format!("{n}/ifindex")).unwrap_or_default();
        let udev = udev_props(fs, &format!("n{}", ifindex.trim()));
        let u = |k: &str| udev.get(k).and_then(|v| clean(v));
        let pci = match (
            fs.raw(&format!("{n}/device/vendor")),
            fs.raw(&format!("{n}/device/device")),
        ) {
            (Some(v), Some(d)) => Some(format!(
                "{}:{}",
                v.trim().trim_start_matches("0x"),
                d.trim().trim_start_matches("0x")
            )),
            _ => None,
        };
        out.push(Nic {
            ifname: ifname.clone(),
            mac,
            model: u("ID_MODEL_FROM_DATABASE"),
            vendor: u("ID_VENDOR_FROM_DATABASE"),
            driver: fs.link_name(&format!("{n}/device/driver")),
            pci_id: pci,
            // reading `speed` of a down link fails with EINVAL; -1 = unknown
            speed_mbps: fs
                .num::<i64>(&format!("{n}/speed"))
                .filter(|s| *s > 0)
                .map(|s| s as u64),
            wireless: fs.exists(&format!("{n}/wireless")) || fs.exists(&format!("{n}/phy80211")),
        });
    }
    out
}

// ------------------------------------------------------------------ TPM

/// TPM 1.2 `caps`: "Manufacturer: 0x49465800\nTCG version: 1.2\nFirmware version: 4.40"
pub fn parse_tpm_caps(text: &str) -> (Option<String>, Option<String>) {
    let mut man = None;
    let mut fw = None;
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim() {
                "Manufacturer" => man = hex_or_dec(v).map(tpm_vendor),
                "Firmware version" => fw = clean(v),
                _ => {}
            }
        }
    }
    (man, fw)
}

pub fn tpm(fs: &Fs) -> Option<Tpm> {
    let t = "sys/class/tpm/tpm0";
    if !fs.exists(t) {
        return None;
    }
    let spec = fs
        .num::<u8>(&format!("{t}/tpm_version_major"))
        .map(|m| match m {
            2 => "2.0".to_string(),
            1 => "1.2".to_string(),
            x => x.to_string(),
        });
    let caps = fs
        .raw(&format!("{t}/caps"))
        .or_else(|| fs.raw(&format!("{t}/device/caps")));
    let (manufacturer, firmware) = caps.as_deref().map(parse_tpm_caps).unwrap_or_default();
    Some(Tpm {
        spec: spec.or(caps.map(|_| "1.2".to_string())),
        manufacturer,
        firmware,
    })
}

// ------------------------------------------------------------------ battery

/// A built-in system battery: `type=Battery` and not `scope=Device` (the kernel marks
/// wireless mice/keyboards/headsets that way; UPSes are `type=UPS`). `present=0` = bay empty.
pub fn internal_battery(fs: &Fs) -> bool {
    fs.list("sys/class/power_supply").iter().any(|n| {
        let b = format!("sys/class/power_supply/{n}");
        fs.raw(&format!("{b}/type"))
            .is_some_and(|t| t.trim() == "Battery")
            && fs
                .raw(&format!("{b}/scope"))
                .is_none_or(|s| s.trim() != "Device")
            && fs
                .raw(&format!("{b}/present"))
                .is_none_or(|p| p.trim() != "0")
    })
}

// ------------------------------------------------------------------ entry point

pub fn collect(root: &Path) -> HwInfo {
    let fs = Fs::new(root);
    let mut hw = HwInfo::default();
    system_and_firmware(&fs, &mut hw);
    cpu(&fs, &mut hw);
    memory(&fs, &mut hw);
    hw.disks = disks(&fs);
    hw.nics = nics(&fs);
    hw.tpm = tpm(&fs);
    hw.internal_battery = internal_battery(&fs);
    hw
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const CPUINFO_X86: &str = "processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 154
model name\t: 12th Gen Intel(R) Core(TM) i7-1265U
stepping\t: 4
microcode\t: 0x433
physical id\t: 0
core id\t\t: 0
flags\t\t: fpu vme sse2

processor\t: 1
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 154
model name\t: 12th Gen Intel(R) Core(TM) i7-1265U
stepping\t: 4
microcode\t: 0x433
physical id\t: 0
core id\t\t: 0
flags\t\t: fpu vme sse2

processor\t: 2
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 154
model name\t: 12th Gen Intel(R) Core(TM) i7-1265U
stepping\t: 4
microcode\t: 0x433
physical id\t: 0
core id\t\t: 1
flags\t\t: fpu vme sse2
";

    // RK3576: 4x Cortex-A72 + 4x Cortex-A53 (arm64 cpuinfo has no "model name")
    fn cpuinfo_rk3576() -> String {
        let mut s = String::new();
        for i in 0..8 {
            let part = if i < 4 { "0xd03" } else { "0xd08" };
            s += &format!(
                "processor\t: {i}\nBogoMIPS\t: 48.00\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: {part}\nCPU revision\t: 4\n\n"
            );
        }
        s
    }

    #[test]
    fn cpuinfo_x86() {
        let (c, h) = parse_cpuinfo(CPUINFO_X86);
        assert!(!h);
        assert_eq!(c.len(), 1);
        let c = &c[0];
        assert_eq!(c.name, "12th Gen Intel(R) Core(TM) i7-1265U");
        assert_eq!(c.vendor.as_deref(), Some("Intel"));
        assert_eq!((c.sockets, c.cores, c.threads), (1, 2, 3));
        assert_eq!(c.microcode.as_deref(), Some("0x433"));
        assert_eq!(cpu_signature(c).as_deref(), Some("06-9a-04"));
        let (_, h) = parse_cpuinfo(&CPUINFO_X86.replace("sse2", "sse2 hypervisor"));
        assert!(h);
    }

    #[test]
    fn cpuinfo_big_little() {
        let (c, _) = parse_cpuinfo(&cpuinfo_rk3576());
        let v: Vec<_> = c
            .iter()
            .map(|c| (c.name.as_str(), c.cores, c.threads))
            .collect();
        assert_eq!(v, [("ARM Cortex-A53", 4, 4), ("ARM Cortex-A72", 4, 4)]);
        assert_eq!(c[0].vendor.as_deref(), Some("ARM"));
    }

    #[test]
    fn udev_memory() {
        let db = "I:123\nE:MEMORY_ARRAY_LOCATION=System Board Or Motherboard\n\
E:MEMORY_DEVICE_0_PRESENT=1\nE:MEMORY_DEVICE_0_SIZE=17179869184\nE:MEMORY_DEVICE_0_LOCATOR=DIMM A1\n\
E:MEMORY_DEVICE_0_TYPE=DDR4\nE:MEMORY_DEVICE_0_SPEED_MTS=3200\nE:MEMORY_DEVICE_0_CONFIGURED_SPEED_MTS=2933\n\
E:MEMORY_DEVICE_0_MANUFACTURER=Samsung\nE:MEMORY_DEVICE_0_PART_NUMBER=M378A2K43EB1-CWE    \n\
E:MEMORY_DEVICE_0_SERIAL_NUMBER=12345ABC\nE:MEMORY_DEVICE_1_PRESENT=0\nE:MEMORY_DEVICE_1_LOCATOR=DIMM A2\n\
E:MEMORY_DEVICE_2_SIZE=8589934592\nE:MEMORY_DEVICE_2_SERIAL_NUMBER=00000000\nE:MEMORY_DEVICE_2_LOCATOR=DIMM B1\n";
        let props: BTreeMap<String, String> = db
            .lines()
            .filter_map(|l| l.strip_prefix("E:")?.split_once('='))
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let m = memory_modules(&props);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].part.as_deref(), Some("M378A2K43EB1-CWE"));
        assert_eq!(m[0].speed_mts, Some(2933));
        assert_eq!(m[1].serial, None); // placeholder
        assert_eq!(
            parse_meminfo_total("MemTotal:       16303512 kB\n"),
            Some(16303512 * 1024)
        );
    }

    #[test]
    fn tpm12_caps() {
        let (m, f) =
            parse_tpm_caps("Manufacturer: 0x49465800\nTCG version: 1.2\nFirmware version: 4.40\n");
        assert_eq!(m.as_deref(), Some("Infineon"));
        assert_eq!(f.as_deref(), Some("4.40"));
    }

    fn w(root: &Path, rel: &str, content: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    /// A fake HPE server tree, read by the real collector.
    #[test]
    fn fake_sysfs_tree() {
        let t = std::env::temp_dir().join(format!("qh-hw-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let r = t.as_path();
        for (f, v) in [
            ("sys_vendor", "HPE\n"),
            ("product_name", "ProLiant DL380 Gen10\n"),
            ("product_version", "Not Specified\n"),
            ("product_serial", "CZ2D1Z0ABC\n"),
            ("product_uuid", "37383638-3330-4D32-3231-44315A304142\n"),
            ("chassis_type", "23\n"),
            ("board_vendor", "HPE\n"),
            ("board_name", "ProLiant DL380 Gen10\n"),
            ("bios_vendor", "HPE\n"),
            ("bios_version", "U30\n"),
            ("bios_date", "08/02/2024\n"),
            ("bios_release", "3.10\n"),
            ("chassis_asset_tag", "To Be Filled By O.E.M.\n"),
        ] {
            w(r, &format!("sys/class/dmi/id/{f}"), v.as_bytes());
        }
        w(
            r,
            &format!("sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL}"),
            &[6, 0, 0, 0, 1],
        );
        w(r, "proc/cpuinfo", CPUINFO_X86.as_bytes());
        w(
            r,
            "proc/meminfo",
            b"MemTotal:       16303512 kB\nMemFree: 1 kB\n",
        );
        w(
            r,
            "sys/devices/system/cpu/vulnerabilities/meltdown",
            b"Not affected\n",
        );
        w(
            r,
            "sys/devices/system/cpu/vulnerabilities/spectre_v2",
            b"Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; BHI: Vulnerable\n",
        );
        w(
            r,
            "sys/devices/system/cpu/vulnerabilities/gather_data_sampling",
            b"Vulnerable: No microcode\n",
        );
        // SATA disk: sys/block/sda is a symlink into the ata path, serial only in the udev db
        let sda = "sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda";
        w(r, &format!("{sda}/size"), b"1953525168\n");
        w(r, &format!("{sda}/dev"), b"8:0\n");
        w(r, &format!("{sda}/removable"), b"0\n");
        w(r, &format!("{sda}/queue/rotational"), b"0\n");
        w(r, &format!("{sda}/device/model"), b"Samsung SSD 870 \n");
        w(r, &format!("{sda}/device/vendor"), b"ATA     \n");
        w(r, &format!("{sda}/device/rev"), b"SVT02B6Q\n");
        std::fs::create_dir_all(r.join("sys/block")).unwrap();
        symlink(r.join(sda), r.join("sys/block/sda")).unwrap();
        w(
            r,
            "run/udev/data/b8:0",
            b"E:ID_BUS=ata\nE:ID_SERIAL_SHORT=S6PNNJ0X123456\n",
        );
        // NVMe: device = controller with model/serial/firmware_rev
        w(r, "sys/block/nvme0n1/size", b"2000409264\n");
        w(r, "sys/block/nvme0n1/dev", b"259:0\n");
        w(r, "sys/block/nvme0n1/queue/rotational", b"0\n");
        w(
            r,
            "sys/block/nvme0n1/device/model",
            b"Samsung SSD 980 PRO 1TB                 \n",
        );
        w(
            r,
            "sys/block/nvme0n1/device/serial",
            b"S5GXNX0T123456A     \n",
        );
        w(r, "sys/block/nvme0n1/device/firmware_rev", b"5B2QGXA7\n");
        // loop device (no `device`) and an empty card reader: skipped
        w(r, "sys/block/loop0/size", b"100\n");
        w(r, "sys/block/sdb/size", b"0\n");
        w(r, "sys/block/sdb/device/model", b"Card Reader\n");
        // NIC with driver symlink and udev names; lo skipped
        w(r, "sys/class/net/eno1/address", b"94:40:c9:aa:bb:cc\n");
        w(r, "sys/class/net/eno1/ifindex", b"2\n");
        w(r, "sys/class/net/eno1/speed", b"1000\n");
        w(r, "sys/class/net/eno1/device/vendor", b"0x14e4\n");
        w(r, "sys/class/net/eno1/device/device", b"0x165f\n");
        std::fs::create_dir_all(r.join("sys/bus/pci/drivers/tg3")).unwrap();
        symlink(
            r.join("sys/bus/pci/drivers/tg3"),
            r.join("sys/class/net/eno1/device/driver"),
        )
        .unwrap();
        w(r, "run/udev/data/n2", b"E:ID_MODEL_FROM_DATABASE=NetXtreme BCM5720 Gigabit Ethernet PCIe\nE:ID_VENDOR_FROM_DATABASE=Broadcom Inc. and subsidiaries\n");
        w(r, "sys/class/net/lo/address", b"00:00:00:00:00:00\n");
        w(r, "sys/class/tpm/tpm0/tpm_version_major", b"2\n");

        let hw = collect(r);
        assert_eq!(hw.system.vendor.as_deref(), Some("HPE"));
        assert_eq!(hw.system.version, None);
        assert_eq!(hw.system.asset_tag, None);
        assert_eq!(hw.system.serial.as_deref(), Some("CZ2D1Z0ABC"));
        assert_eq!(
            hw.system.uuid.as_deref(),
            Some("37383638-3330-4d32-3231-44315a304142")
        );
        assert_eq!(hw.firmware.date.as_deref(), Some("2024-08-02"));
        assert_eq!(hw.firmware.mode, Some("uefi"));
        assert_eq!(hw.firmware.secure_boot, Some(true));
        assert_eq!(hw.memory_bytes, Some(16303512 * 1024));
        assert_eq!(hw.cpu_vulns.len(), 3);
        let d: Vec<_> = hw.disks.iter().map(|d| d.dev.as_str()).collect();
        assert_eq!(d, ["nvme0n1", "sda"]);
        let sda = &hw.disks[1];
        assert_eq!(sda.vendor, None);
        assert_eq!(sda.serial.as_deref(), Some("S6PNNJ0X123456"));
        assert_eq!(sda.bus.as_deref(), Some("sata"));
        assert_eq!(sda.firmware.as_deref(), Some("SVT02B6Q"));
        assert_eq!(sda.size_bytes, 1953525168 * 512);
        assert_eq!(
            hw.disks[0].model.as_deref(),
            Some("Samsung SSD 980 PRO 1TB")
        );
        assert_eq!(hw.disks[0].serial.as_deref(), Some("S5GXNX0T123456A"));
        assert_eq!(hw.nics.len(), 1);
        let n = &hw.nics[0];
        assert_eq!(n.driver.as_deref(), Some("tg3"));
        assert_eq!(n.pci_id.as_deref(), Some("14e4:165f"));
        assert_eq!(n.speed_mbps, Some(1000));
        assert_eq!(hw.tpm.as_ref().unwrap().spec.as_deref(), Some("2.0"));

        // rendered BOM is self-consistent
        let bom = to_bom(
            &hw,
            &BomInput {
                hostname: "srv01",
                agent_id: "srv01.site1",
                arch: "x86_64",
                os: "linux",
                tool_version: "0.1.0",
                timestamp: "2026-12-15T10:00:00Z".into(),
                serial_number: "urn:uuid:00000000-0000-4000-8000-000000000000".into(),
                elapsed_ms: 1,
            },
        );
        let v = serde_json::to_value(&bom).unwrap();
        let props = |c: &serde_json::Value| -> BTreeMap<String, String> {
            c["properties"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| {
                    (
                        p["name"].as_str().unwrap().into(),
                        p["value"].as_str().unwrap().into(),
                    )
                })
                .collect()
        };
        let dp = props(&v["metadata"]["component"]);
        assert_eq!(dp["qh:hw:form-factor"], "server");
        assert_eq!(dp["qh:hw:virtual"], "false");
        assert_eq!(dp["qh:hw:secure-boot"], "enabled");
        assert_eq!(dp["qh:cpu-vuln-vulnerable-count"], "2"); // GDS + BHI inside spectre_v2
        assert_eq!(v["metadata"]["component"]["manufacturer"]["name"], "HPE");
        let classes: Vec<String> = v["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| props(c)["qh:hw:class"].clone())
            .collect();
        assert_eq!(classes, ["firmware", "cpu", "disk", "disk", "nic", "tpm"]);
        std::fs::write(
            std::env::temp_dir().join("qh-hardware-sample-bom.json"),
            serde_json::to_vec_pretty(&v).unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn batteries() {
        let t = std::env::temp_dir().join(format!("qh-hw-bat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let fs = Fs::new(&t);
        assert!(!internal_battery(&fs), "no power_supply dir");
        w(&t, "sys/class/power_supply/AC/type", b"Mains\n");
        w(
            &t,
            "sys/class/power_supply/hidpp_battery_0/type",
            b"Battery\n",
        );
        w(
            &t,
            "sys/class/power_supply/hidpp_battery_0/scope",
            b"Device\n",
        );
        w(&t, "sys/class/power_supply/ups/type", b"UPS\n");
        assert!(
            !internal_battery(&fs),
            "mouse battery and UPS are not the system's"
        );
        w(&t, "sys/class/power_supply/BAT1/type", b"Battery\n");
        w(&t, "sys/class/power_supply/BAT1/present", b"0\n");
        assert!(!internal_battery(&fs), "empty bay");
        w(&t, "sys/class/power_supply/BAT0/type", b"Battery\n");
        w(&t, "sys/class/power_supply/BAT0/present", b"1\n");
        assert!(internal_battery(&fs));
        let _ = std::fs::remove_dir_all(&t);
    }

    /// Raspberry Pi style: no DMI, device tree model + serial.
    #[test]
    fn devicetree_board() {
        let t = std::env::temp_dir().join(format!("qh-hw-dt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        w(
            &t,
            "sys/firmware/devicetree/base/model",
            b"Raspberry Pi 4 Model B Rev 1.4\0",
        );
        w(
            &t,
            "sys/firmware/devicetree/base/compatible",
            b"raspberrypi,4-model-b\0brcm,bcm2711\0",
        );
        w(
            &t,
            "sys/firmware/devicetree/base/serial-number",
            b"10000000abcdef01\0",
        );
        let mut hw = HwInfo::default();
        system_and_firmware(&Fs::new(&t), &mut hw);
        assert_eq!(
            hw.system.model.as_deref(),
            Some("Raspberry Pi 4 Model B Rev 1.4")
        );
        assert_eq!(hw.system.vendor.as_deref(), Some("raspberrypi"));
        assert_eq!(hw.system.serial.as_deref(), Some("10000000abcdef01"));
        assert_eq!(hw.firmware.mode, None);
        let _ = std::fs::remove_dir_all(&t);
    }
}
