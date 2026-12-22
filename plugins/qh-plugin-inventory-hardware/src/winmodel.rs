//! Windows: one PowerShell/CIM call (same pattern as the hotfix reader of inventory-software)
//! and a pure parser, unit-tested on every OS with captured output.
//!
//! Classes used are readable without the TPM namespace's admin rights except `Win32_Tpm`
//! (the agent runs plugins as SYSTEM on Windows today; under a reduced token the TPM simply
//! comes out as absent and a warning is emitted).

use crate::model::*;
use serde_json::Value;

pub const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$cs   = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1 Manufacturer,Model,SystemFamily,SystemSKUNumber,TotalPhysicalMemory
$csp  = Get-CimInstance Win32_ComputerSystemProduct | Select-Object -First 1 IdentifyingNumber,UUID,Version
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1 Manufacturer,SMBIOSBIOSVersion,SerialNumber,SystemBiosMajorVersion,SystemBiosMinorVersion,@{n='ReleaseDate';e={ if ($_.ReleaseDate) { ([datetime]$_.ReleaseDate).ToString('yyyy-MM-dd') } }}
$board= Get-CimInstance Win32_BaseBoard | Select-Object -First 1 Manufacturer,Product,Version,SerialNumber
$encl = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1 @{n='ChassisTypes';e={ @($_.ChassisTypes) }},SMBIOSAssetTag
$cpu  = @(Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,Description)
$uc   = $null
$uct  = $null
$r = (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0').'Update Revision'
if ($null -ne $r) {
  $uct = $r.GetType().Name
  if ($r -is [byte[]]) { $uc = ($r | ForEach-Object { $_.ToString('x2') }) -join '' }
  else { try { $uc = 'q:' + ([uint64]$r).ToString() } catch { $uc = 'q:' + [BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$r), 0).ToString() } }
}
$mem  = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity,Manufacturer,PartNumber,SerialNumber,Speed,ConfiguredClockSpeed,DeviceLocator,BankLabel,SMBIOSMemoryType)
$disk = @(Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,Model,SerialNumber,FirmwareVersion,MediaType,BusType,Size)
$nic  = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Select-Object Name,Manufacturer,MACAddress,Speed,NetConnectionID,PNPDeviceID,ServiceName)
$fw   = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').PEFirmwareType
$sb   = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
$bat  = @(Get-CimInstance Win32_PortableBattery).Count
$tpm  = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm | Select-Object -First 1 SpecVersion,ManufacturerId,ManufacturerIdTxt,ManufacturerVersion
[pscustomobject]@{ cs=$cs; csp=$csp; bios=$bios; board=$board; encl=$encl; cpu=$cpu; ucode=$uc; ucode_type=$uct; mem=$mem; disk=$disk; nic=$nic; bat=$bat; fwtype=$fw; sb=$sb; tpm=$tpm } | ConvertTo-Json -Compress -Depth 4
"#;

/// PowerShell serializes a 1-element array as an object and an empty one as null: accept all.
fn as_list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(o @ Value::Object(_)) => vec![o],
        _ => vec![],
    }
}

fn st(x: &Value, k: &str) -> Option<String> {
    match x.get(k)? {
        Value::String(s) => clean(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Identifier as-is (trimmed): never placeholder-filtered ("0" is disk 0, not "no value").
fn id(x: &Value, k: &str) -> Option<String> {
    match x.get(k)? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn nu(x: &Value, k: &str) -> Option<u64> {
    match x.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// "Intel64 Family 6 Model 154 Stepping 4" → (6, 154, 4)
pub fn parse_cpu_description(d: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    let t: Vec<&str> = d.split_whitespace().collect();
    let after = |k: &str| {
        t.iter()
            .position(|x| x.eq_ignore_ascii_case(k))
            .and_then(|i| t.get(i + 1))
            .and_then(|v| v.parse().ok())
    };
    (after("Family"), after("Model"), after("Stepping"))
}

/// Registry "Update Revision" (hex): 8 bytes with the revision in the high DWORD, little-endian
/// ("0000000033040000" → 0x433, low DWORD if the high one is zero), or 4 bytes on newer builds.
pub fn parse_update_revision(hex: &str) -> Option<String> {
    // REG_QWORD variant, emitted by the script as "q:<decimal>": same layout as the 8 bytes LE
    if let Some(q) = hex.strip_prefix("q:") {
        let v = q.trim().parse::<u64>().ok()?;
        return parse_update_revision(&format!("{:016x}", v.swap_bytes()));
    }
    let b: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    // Newer builds store only the 4-byte revision ("fa000000" → 0xfa); older ones 8 bytes
    // with the revision in the high DWORD.
    let r = match b.len() {
        n if n >= 8 => {
            let hi = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            let lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if hi != 0 { hi } else { lo }
        }
        n if n >= 4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        _ => return None,
    };
    (r != 0).then(|| format!("{r:#x}"))
}

/// SMBIOS type 17 memory type (Win32_PhysicalMemory.SMBIOSMemoryType); same names as udev.
pub fn smbios_mem_type(t: u64) -> Option<&'static str> {
    Some(match t {
        18 => "DDR",
        19 => "DDR2",
        24 => "DDR3",
        26 => "DDR4",
        27 => "LPDDR",
        28 => "LPDDR2",
        29 => "LPDDR3",
        30 => "LPDDR4",
        34 => "DDR5",
        35 => "LPDDR5",
        _ => return None,
    })
}

/// MSFT_PhysicalDisk.BusType
pub fn bus_type(t: u64) -> Option<&'static str> {
    Some(match t {
        1 => "scsi",
        2 => "atapi",
        3 => "ata",
        6 => "fc",
        7 => "usb",
        8 => "raid",
        9 => "iscsi",
        10 => "sas",
        11 => "sata",
        12 => "sd",
        13 => "mmc",
        14 | 15 => "virtual",
        16 => "storage-spaces",
        17 => "nvme",
        _ => return None,
    })
}

/// "PCI\VEN_8086&DEV_15BC&SUBSYS..." → "8086:15bc"
pub fn pci_id_from_pnp(pnp: &str) -> Option<String> {
    let u = pnp.to_ascii_uppercase();
    if !u.starts_with("PCI\\") {
        return None;
    }
    let get = |k: &str| {
        u.split(['\\', '&'])
            .find_map(|p| p.strip_prefix(k))
            .map(|v| v.to_ascii_lowercase())
    };
    Some(format!("{}:{}", get("VEN_")?, get("DEV_")?))
}

pub fn parse(json: &str) -> Result<HwInfo, String> {
    let v: Value = serde_json::from_str(json.trim().trim_start_matches('\u{feff}'))
        .map_err(|e| format!("powershell json: {e}"))?;
    let null = Value::Null;
    let o = |k: &str| v.get(k).unwrap_or(&null);
    let mut hw = HwInfo::default();

    let (cs, csp, bios, board, encl) = (o("cs"), o("csp"), o("bios"), o("board"), o("encl"));
    hw.system = System {
        vendor: st(cs, "Manufacturer"),
        model: st(cs, "Model"),
        version: st(csp, "Version"),
        family: st(cs, "SystemFamily"),
        sku: st(cs, "SystemSKUNumber"),
        serial: st(csp, "IdentifyingNumber").or_else(|| st(bios, "SerialNumber")),
        uuid: st(csp, "UUID").and_then(|u| clean_uuid(&u)),
        chassis_type: as_list(encl.get("ChassisTypes"))
            .into_iter()
            .chain(encl.get("ChassisTypes").filter(|c| c.is_number()))
            .find_map(|c| c.as_u64())
            .map(|c| c as u8),
        asset_tag: st(encl, "SMBIOSAssetTag"),
        board_vendor: st(board, "Manufacturer"),
        board_model: st(board, "Product"),
        board_version: st(board, "Version"),
        board_serial: st(board, "SerialNumber"),
    };
    hw.memory_bytes = nu(cs, "TotalPhysicalMemory");
    let release = match (
        nu(bios, "SystemBiosMajorVersion"),
        nu(bios, "SystemBiosMinorVersion"),
    ) {
        (Some(a), Some(b)) if a != 255 && b != 255 => Some(format!("{a}.{b}")),
        _ => None,
    };
    hw.firmware = Firmware {
        vendor: st(bios, "Manufacturer"),
        version: st(bios, "SMBIOSBIOSVersion"),
        date: st(bios, "ReleaseDate").and_then(|d| iso_date(&d)),
        release,
        mode: match nu(&v, "fwtype") {
            Some(1) => Some("bios"),
            Some(2) => Some("uefi"),
            _ => None,
        },
        // the State key exists only on UEFI systems
        secure_boot: nu(&v, "sb").map(|s| s == 1),
    };

    // CPUs: one Win32_Processor per socket; group by model name like on Linux
    let ucode = v
        .get("ucode")
        .and_then(Value::as_str)
        .and_then(parse_update_revision);
    if ucode.is_none() {
        hw.warnings.push(format!(
            "microcode revision not read (Update Revision: type={}, value={})",
            v.get("ucode_type")
                .and_then(Value::as_str)
                .unwrap_or("absent"),
            v.get("ucode").and_then(Value::as_str).unwrap_or("null")
        ));
    }
    for p in as_list(v.get("cpu")) {
        let name = st(p, "Name").unwrap_or_else(|| "unknown CPU".into());
        let (fam, model, step) = parse_cpu_description(&st(p, "Description").unwrap_or_default());
        let (cores, threads) = (
            nu(p, "NumberOfCores").unwrap_or(0) as u32,
            nu(p, "NumberOfLogicalProcessors").unwrap_or(0) as u32,
        );
        match hw.cpus.iter_mut().find(|c| c.name == name) {
            Some(c) => {
                c.sockets += 1;
                c.cores += cores;
                c.threads += threads;
            }
            None => hw.cpus.push(Cpu {
                name,
                vendor: st(p, "Manufacturer").and_then(|m| cpu_vendor(&m)),
                sockets: 1,
                cores,
                threads,
                family: fam,
                model,
                stepping: step,
                microcode: ucode.clone(),
            }),
        }
    }

    for m in as_list(v.get("mem")) {
        let size = nu(m, "Capacity").unwrap_or(0);
        if size == 0 {
            continue;
        }
        hw.modules.push(MemModule {
            locator: st(m, "DeviceLocator"),
            bank: st(m, "BankLabel"),
            size_bytes: size,
            mtype: nu(m, "SMBIOSMemoryType")
                .and_then(smbios_mem_type)
                .map(str::to_string),
            speed_mts: nu(m, "ConfiguredClockSpeed")
                .filter(|s| *s > 0)
                .or(nu(m, "Speed"))
                .map(|s| s as u32),
            manufacturer: st(m, "Manufacturer"),
            part: st(m, "PartNumber"),
            serial: st(m, "SerialNumber"),
        });
    }

    for d in as_list(v.get("disk")) {
        let bus = nu(d, "BusType").and_then(bus_type);
        hw.disks.push(Disk {
            dev: id(d, "DeviceId").unwrap_or_default(),
            model: st(d, "Model").or_else(|| st(d, "FriendlyName")),
            vendor: None,
            serial: st(d, "SerialNumber"),
            firmware: st(d, "FirmwareVersion"),
            size_bytes: nu(d, "Size").unwrap_or(0),
            media: match nu(d, "MediaType") {
                Some(3) => Some("hdd"),
                Some(4) => Some("ssd"),
                Some(5) => Some("scm"),
                _ => None,
            },
            removable: bus == Some("usb") || bus == Some("sd"),
            bus: bus.map(str::to_string),
        });
    }

    for n in as_list(v.get("nic")) {
        let pnp = st(n, "PNPDeviceID")
            .unwrap_or_default()
            .to_ascii_uppercase();
        // software/virtual devices that still claim PhysicalAdapter=True
        if pnp.starts_with("ROOT\\") || pnp.starts_with("SWD\\") || pnp.starts_with("BTH") {
            continue;
        }
        let Some(mac) = st(n, "MACAddress").and_then(|m| norm_mac(&m)) else {
            continue;
        };
        let name = st(n, "Name");
        hw.nics.push(Nic {
            ifname: st(n, "NetConnectionID")
                .or_else(|| name.clone())
                .unwrap_or_default(),
            mac,
            model: name.clone(),
            vendor: st(n, "Manufacturer"),
            driver: st(n, "ServiceName"),
            pci_id: pci_id_from_pnp(&pnp),
            // bit/s; disconnected adapters report 2^63-1
            speed_mbps: nu(n, "Speed")
                .filter(|s| *s > 0 && *s < 1_000_000_000_000_000)
                .map(|s| s / 1_000_000),
            wireless: name.as_deref().is_some_and(|n| {
                let n = n.to_lowercase();
                n.contains("wi-fi")
                    || n.contains("wireless")
                    || n.contains("wlan")
                    || n.contains("802.11")
            }),
        });
    }

    // Win32_PortableBattery comes from SMBIOS type 22: the built-in battery only.
    // Win32_Battery would also list a USB UPS and turn a desktop into a "laptop".
    hw.internal_battery = nu(&v, "bat").unwrap_or(0) > 0;

    let tpm = o("tpm");
    if tpm.is_object() {
        hw.tpm = Some(Tpm {
            // "2.0, 0, 1.59" → "2.0"
            spec: st(tpm, "SpecVersion").and_then(|s| s.split(',').next().and_then(clean)),
            manufacturer: nu(tpm, "ManufacturerId")
                .filter(|id| *id != 0)
                .map(|id| tpm_vendor(id as u32))
                .or_else(|| st(tpm, "ManufacturerIdTxt")),
            firmware: st(tpm, "ManufacturerVersion"),
        });
    }
    Ok(hw)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of real Windows PowerShell 5.1 output (single CPU and single disk serialized
    /// as objects, not arrays).
    const SAMPLE: &str = r#"{"cs":{"Manufacturer":"LENOVO","Model":"21C1S0YE00","SystemFamily":"ThinkPad T14 Gen 3","SystemSKUNumber":"LENOVO_MT_21C1_BU_Think_FM_ThinkPad T14 Gen 3","TotalPhysicalMemory":33884434432},
"csp":{"IdentifyingNumber":"PF3XYZ12","UUID":"5A2E6B01-1B2C-11B2-A85C-D1E2F3A4B5C6","Version":"ThinkPad T14 Gen 3"},
"bios":{"Manufacturer":"LENOVO","SMBIOSBIOSVersion":"R23ET70W (1.46 )","SerialNumber":"PF3XYZ12","SystemBiosMajorVersion":1,"SystemBiosMinorVersion":46,"ReleaseDate":"2024-05-14"},
"board":{"Manufacturer":"LENOVO","Product":"21C1S0YE00","Version":"SDK0T76530 WIN","SerialNumber":"L1HF2AB0CDE"},
"encl":{"ChassisTypes":[10],"SMBIOSAssetTag":"No Asset Information"},
"cpu":{"Name":"12th Gen Intel(R) Core(TM) i7-1265U","Manufacturer":"GenuineIntel","NumberOfCores":10,"NumberOfLogicalProcessors":12,"Description":"Intel64 Family 6 Model 154 Stepping 4"},
"ucode":"0000000033040000",
"mem":[{"Capacity":17179869184,"Manufacturer":"Samsung","PartNumber":"M471A2G43CB2-CWE   ","SerialNumber":"00000000","Speed":3200,"ConfiguredClockSpeed":3200,"DeviceLocator":"ChannelA-DIMM0","BankLabel":"BANK 0","SMBIOSMemoryType":26},
       {"Capacity":17179869184,"Manufacturer":"Samsung","PartNumber":"M471A2G43CB2-CWE","SerialNumber":"3A1B2C3D","Speed":3200,"ConfiguredClockSpeed":3200,"DeviceLocator":"ChannelB-DIMM0","BankLabel":"BANK 2","SMBIOSMemoryType":26}],
"disk":{"DeviceId":"0","FriendlyName":"SAMSUNG MZVL21T0HCLR-00BL2","Model":"SAMSUNG MZVL21T0HCLR-00BL2","SerialNumber":"0025_3881_1A2B_3C4D.","FirmwareVersion":"SL2QFXV7","MediaType":4,"BusType":17,"Size":1024209543168},
"nic":[{"Name":"Intel(R) Ethernet Connection (16) I219-LM","Manufacturer":"Intel","MACAddress":"8C:8C:AA:11:22:33","Speed":9223372036854775807,"NetConnectionID":"Ethernet","PNPDeviceID":"PCI\\VEN_8086&DEV_1A1E&SUBSYS_22CB17AA&REV_00\\3&11583659&0&FE","ServiceName":"e1dexpress"},
       {"Name":"Intel(R) Wi-Fi 6E AX211 160MHz","Manufacturer":"Intel Corporation","MACAddress":"A0:B1:C2:D3:E4:F5","Speed":866700000,"NetConnectionID":"Wi-Fi","PNPDeviceID":"PCI\\VEN_8086&DEV_51F0&SUBSYS_00948086&REV_01\\3&11583659&0&A3","ServiceName":"Netwtw10"},
       {"Name":"Bluetooth Device (Personal Area Network)","Manufacturer":"Microsoft","MACAddress":"A0:B1:C2:D3:E4:F9","Speed":3000000,"NetConnectionID":"Bluetooth","PNPDeviceID":"BTH\\MS_BTHPAN\\6&2A1C","ServiceName":"BthPan"}],
"bat":1,"fwtype":2,"sb":1,
"tpm":{"SpecVersion":"2.0, 0, 1.59","ManufacturerId":1398033696,"ManufacturerIdTxt":"STM ","ManufacturerVersion":"1.769.0.0"}}"#;

    #[test]
    fn parse_sample() {
        let hw = parse(SAMPLE).unwrap();
        let s = &hw.system;
        assert_eq!(s.vendor.as_deref(), Some("LENOVO"));
        assert_eq!(s.serial.as_deref(), Some("PF3XYZ12"));
        assert_eq!(
            s.uuid.as_deref(),
            Some("5a2e6b01-1b2c-11b2-a85c-d1e2f3a4b5c6")
        );
        assert_eq!(s.chassis_type, Some(10));
        assert_eq!(
            form_factor(s.chassis_type, None, hw.internal_battery).0,
            "laptop"
        );
        assert!(hw.internal_battery);
        assert_eq!(hw.firmware.version.as_deref(), Some("R23ET70W (1.46 )"));
        assert_eq!(hw.firmware.release.as_deref(), Some("1.46"));
        assert_eq!(hw.firmware.mode, Some("uefi"));
        assert_eq!(hw.firmware.secure_boot, Some(true));
        let c = &hw.cpus[0];
        assert_eq!((c.sockets, c.cores, c.threads), (1, 10, 12));
        assert_eq!(c.vendor.as_deref(), Some("Intel"));
        assert_eq!(cpu_signature(c).as_deref(), Some("06-9a-04"));
        assert_eq!(c.microcode.as_deref(), Some("0x433"));
        assert_eq!(hw.modules.len(), 2);
        assert_eq!(hw.modules[0].serial, None);
        assert_eq!(hw.modules[0].mtype.as_deref(), Some("DDR4"));
        assert_eq!(hw.disks.len(), 1);
        assert_eq!(hw.disks[0].dev, "0", "disk 0 is an id, not a placeholder");
        assert_eq!(hw.disks[0].bus.as_deref(), Some("nvme"));
        assert!(hw.warnings.is_empty(), "{:?}", hw.warnings);
        assert_eq!(hw.disks[0].media, Some("ssd"));
        assert_eq!(hw.nics.len(), 2, "bluetooth PAN dropped");
        assert_eq!(hw.nics[0].pci_id.as_deref(), Some("8086:1a1e"));
        assert_eq!(hw.nics[0].speed_mbps, None);
        assert!(hw.nics[1].wireless);
        assert_eq!(hw.nics[1].speed_mbps, Some(866));
        let t = hw.tpm.as_ref().unwrap();
        assert_eq!(t.spec.as_deref(), Some("2.0"));
        assert_eq!(t.manufacturer.as_deref(), Some("STMicroelectronics"));
        assert_eq!(t.firmware.as_deref(), Some("1.769.0.0"));
    }

    #[test]
    fn empty_and_missing() {
        let hw = parse(r#"{"cs":null,"cpu":null,"mem":null,"disk":null,"nic":null,"tpm":null}"#)
            .unwrap();
        assert!(hw.cpus.is_empty() && hw.tpm.is_none() && hw.system.vendor.is_none());
        assert!(parse("not json").is_err());
    }

    #[test]
    fn helpers() {
        assert_eq!(
            parse_update_revision("0000000033040000").as_deref(),
            Some("0x433")
        );
        assert_eq!(
            parse_update_revision("00000000161020a0").as_deref(),
            Some("0xa0201016")
        );
        assert_eq!(parse_update_revision("0000000000000000"), None);
        // Windows 11 26H2, NUC10i3FNK (Comet Lake): 4-byte REG_BINARY
        assert_eq!(parse_update_revision("fa000000").as_deref(), Some("0xfa"));
        assert_eq!(parse_update_revision("fa00"), None);
        // REG_QWORD 0x000000f8_00000000 (rev 0xf8 in the high DWORD)
        let q = format!("q:{}", 0xf8u64 << 32);
        assert_eq!(parse_update_revision(&q).as_deref(), Some("0xf8"));
        let hw = parse(r#"{"cpu":{"Name":"x"},"ucode":null}"#).unwrap();
        assert!(hw.warnings[0].contains("type=absent"));
        assert_eq!(
            parse_cpu_description("AMD64 Family 25 Model 33 Stepping 0"),
            (Some(25), Some(33), Some(0))
        );
        assert_eq!(pci_id_from_pnp("USB\\VID_0BDA&PID_8153\\000001"), None);
    }
}
