# test-windows.ps1 - smoke test of qhagent core + plugins on Windows (PowerShell 5.1 or 7).
# Run from an ELEVATED prompt in the project root, after: cargo build --release --workspace
#   powershell -ExecutionPolicy Bypass -File .\scripts\test-windows.ps1
# Optional switches (they change the system):
#   -Faults   disable the Windows Update service and let patch-os-apply repair it (level 1)
#   -Reset    run the level-2 components reset (DataStore, Download, catroot2 renamed to *.qh-bak-*)
#   -Install  install the pending security updates through a signed job (no automatic reboot)
#   -Bin DIR  use the binaries in DIR instead of target\release
#   -Pkg      pkg plugin with a test MSI built here (installs and removes 'qhagent test package')
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
param([switch]$Faults, [switch]$Reset, [switch]$Install, [switch]$Pkg, [string]$Bin)
$ErrorActionPreference = 'Stop'
# PowerShell 7.3+ changed native argument quoting; the JSON params below use the classic escaping.
if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandArgumentPassing = 'Legacy' }
# qhagent writes UTF-8 on stdout; PowerShell decodes native output with [Console]::OutputEncoding
# (OEM code page by default: 'Intel®' would become 'IntelÂ®'). Force UTF-8, restore at the end.
$origEnc = [Console]::OutputEncoding
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$Root = Split-Path -Parent $PSScriptRoot
$B    = if ($Bin) { (Resolve-Path $Bin).Path } else { Join-Path $Root 'target\release' }
$T    = Join-Path $env:TEMP 'qhtest'
$script:pass = 0; $script:fail = 0
function Ok($m)      { $script:pass++; Write-Host "  PASS $m" -ForegroundColor Green }
function Ko($m, $w)  { $script:fail++; Write-Host "  FAIL $m ($w)" -ForegroundColor Red }

foreach ($exe in 'qhctl.exe','qhagent.exe','qh-plugin-hello.exe','qh-plugin-inventory-software.exe','qh-plugin-inventory-hardware.exe','qh-plugin-patch-os.exe','qh-plugin-patch-os-apply.exe','qh-plugin-pkg.exe') {
    if (-not (Test-Path (Join-Path $B $exe))) { throw "Missing $B\$exe : run 'cargo build --release --workspace' first" }
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host "WARNING: not elevated - per-user hives of other users will be unreadable" -ForegroundColor Yellow }

if (Test-Path $T) { Remove-Item -Recurse -Force $T }
New-Item -ItemType Directory -Force "$T\keys","$T\plugins","$T\state" | Out-Null

# Run an exe, return stdout as string (stderr discarded), never throw on non-zero exit.
function Exe([string]$exe) {
    $ErrorActionPreference = 'Continue'
    $out = & (Join-Path $B $exe) @args 2>$null
    return ($out -join "`n")
}
function Envelope([string]$json) { try { return $json | ConvertFrom-Json } catch { return $null } }

Write-Host "== setup" -ForegroundColor Cyan
Exe qhctl.exe keygen "$T\keys\plugins" | Out-Null
Exe qhctl.exe keygen "$T\keys\jobs"    | Out-Null
foreach ($p in @(@{n='hello'; exe='qh-plugin-hello.exe'}, @{n='inventory-software'; exe='qh-plugin-inventory-software.exe'}, @{n='inventory-hardware'; exe='qh-plugin-inventory-hardware.exe'}, @{n='patch-os'; exe='qh-plugin-patch-os.exe'}, @{n='patch-os-apply'; exe='qh-plugin-patch-os-apply.exe'}, @{n='pkg'; exe='qh-plugin-pkg.exe'})) {
    Copy-Item (Join-Path $B $p.exe) "$T\plugins\"
    $dir = "qh-plugin-$($p.n)"
    Exe qhctl.exe sign-plugin --key "$T\keys\plugins.key" `
        --manifest (Join-Path $Root "plugins\$dir\packaging\$($p.n).manifest.template.json") `
        --binary "windows=$T\plugins\$($p.exe)" --dir "$T\plugins" | Out-Null
}
$pk = (Get-Content "$T\keys\plugins.pub" -Raw).Trim()
$jk = (Get-Content "$T\keys\jobs.pub" -Raw).Trim()
$toml = @"
agent_id = "test01.site1"
state_dir = '$T\state'
plugin_dir = '$T\plugins'
allow_mutating = false
[trust]
plugin_keys = ["$pk"]
job_keys = ["$jk"]
[plugins]
enabled = ["hello", "inventory-software", "inventory-hardware", "patch-os", "patch-os-apply", "pkg"]
"@
[System.IO.File]::WriteAllText("$T\agent.toml", $toml, (New-Object System.Text.UTF8Encoding $false))
$cfg = "$T\agent.toml"

Write-Host "== core <-> plugin" -ForegroundColor Cyan
$r = Envelope (Exe qhagent.exe -c $cfg invoke hello ping)
if ($r -and $r.status -eq 'ok' -and $r.output.os -eq 'windows') { Ok "invoke hello ping over named pipe" } else { Ko "invoke hello ping" "$($r.status) $($r.error)" }
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Envelope (Exe qhagent.exe -c $cfg invoke hello sleep --params '{\"secs\":20}')
$ms = $sw.ElapsedMilliseconds
if ($r -and $r.status -eq 'timeout') { Ok "manifest timeout enforced" } else { Ko "timeout" "$($r.status)" }
if ($ms -lt 8000) { Ok "plugin killed promptly ($ms ms)" } else { Ko "plugin killed promptly" "$ms ms" }
if (-not (Get-Process qh-plugin-hello -ErrorAction SilentlyContinue)) { Ok "no orphan plugin process" } else { Ko "orphan plugin process" "still running" }

Write-Host "== policy" -ForegroundColor Cyan
$r = Envelope (Exe qhagent.exe -c $cfg invoke hello echo)
if ($r -and $r.status -eq 'rejected') { Ok "mutating action from CLI rejected" } else { Ko "mutating from CLI" "$($r.status)" }
Exe qhctl.exe sign-job --key "$T\keys\jobs.key" --agent test01.site1 --plugin hello --action echo --params '{\"x\":1}' --ttl 1h --out "$T\job.json" | Out-Null
$r = Envelope (Exe qhagent.exe -c $cfg apply-job "$T\job.json")
if ($r -and $r.status -eq 'rejected' -and $r.error -like '*host policy*') { Ok "signed job blocked by allow_mutating=false" } else { Ko "host policy" "$($r.status) $($r.error)" }
$r = Envelope (Exe qhagent.exe -c $cfg apply-job "$T\job.json")
if ($r -and $r.error -like '*replay*') { Ok "replay rejected" } else { Ko "replay" "$($r.error)" }

Write-Host "== inventory-software" -ForegroundColor Cyan
$sw = [Diagnostics.Stopwatch]::StartNew()
$raw = Exe qhagent.exe -c $cfg invoke inventory-software collect
$r = Envelope $raw
if ($r -and $r.status -eq 'ok') { Ok "collect ok ($($sw.ElapsedMilliseconds) ms)" } else { Ko "collect" "$($r.status) $($r.error)"; $r = $null }
if ($r) {
    $bom = $r.output
    [System.IO.File]::WriteAllText("$T\bom.json", ($bom | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding $false))
    $h = @($bom.components | Where-Object { $_.type -eq 'operating-system' })[0]
    if ($bom.metadata.component.type -eq 'device') { Ok "metadata.component is the machine ($($bom.metadata.component.name))" } else { Ko "metadata.component" "type $($bom.metadata.component.type)" }
    Write-Host "    host: $($h.name) $($h.version)"
    Write-Host "    host cpe: $($h.cpe)"
    $meta = $bom.metadata.properties | ForEach-Object { "$($_.name)=$($_.value)" }
    Write-Host "    meta: $($meta -join ', ')"
    if ($h.cpe) { Ok "OS CPE mapped" } else { Ko "OS CPE" "no mapping for this build" }
    $hot = @($h.properties | Where-Object name -eq 'qh:windows:hotfix')
    if ($hot.Count -gt 0) { Ok "hotfixes collected ($($hot.Count))" } else { Ko "hotfixes" "none found" }

    # Independent ground truth: enumerate the same registry keys from PowerShell
    $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -like 'S-1-5-21-*' -and $_.PSChildName -notlike '*_Classes' } |
        ForEach-Object { $paths += "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    $truth = @(Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object {
        $_.DisplayName -and -not $_.ParentKeyName -and
        @('update','hotfix','security update','service pack') -notcontains ("$($_.ReleaseType)".ToLower()) -and
        $_.DisplayName -notlike 'Security Update for*' -and $_.DisplayName -notlike 'Update for*' -and $_.DisplayName -notlike 'Hotfix for*' })
    $truthNames = @($truth | ForEach-Object { $_.DisplayName.Trim() } | Sort-Object -Unique)
    $bomNames = @($bom.components | Where-Object { ($_.properties | Where-Object name -eq 'qh:source').value -eq 'registry' } | ForEach-Object { $_.name } | Sort-Object -Unique)
    $missing = @($truthNames | Where-Object { $bomNames -notcontains $_ })
    if ($missing.Count -eq 0) { Ok "registry: every program seen by PowerShell is in the BOM ($($bomNames.Count) unique names)" }
    else {
        Ko "registry coverage" "$($missing.Count) missing, e.g. $($missing[0..2] -join '; ')"
        $missing | Select-Object -First 5 | ForEach-Object { Write-Host "      missing: '$_'  [$((($_.ToCharArray() | Where-Object { [int]$_ -gt 127 } | ForEach-Object { 'U+{0:X4}' -f [int]$_ }) -join ' '))]" }
    }

    $withCpe = @($bom.components | Where-Object { $_.cpe })
    Write-Host "    components with high-confidence CPE: $($withCpe.Count) / $($bom.components.Count)"
    $withCpe | Select-Object -First 15 | ForEach-Object { Write-Host ("      {0,-45} {1}" -f $_.name.Substring(0,[Math]::Min(45,$_.name.Length)), $_.cpe) }
    $roles = @($bom.components | Where-Object { ($_.properties | Where-Object name -eq 'qh:source').value -eq 'windows-feature' })
    if ($h.name -like '*Server*') { if ($roles.Count -gt 0) { Ok "server roles/features collected ($($roles.Count))" } else { Ko "server roles" "none" } }

    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) {
        $ErrorActionPreference = 'Continue'
        $v = & python (Join-Path $Root 'scripts\validate-bom.py') "$T\bom.json" 2>&1
        if ($LASTEXITCODE -eq 0) { Ok "BOM valid against CycloneDX 1.6 schema" } elseif ("$v" -like '*No module named*') { Write-Host "  SKIP schema validation (pip install cyclonedx-python-lib[json-validation])" } else { Ko "CycloneDX schema" "$v" }
        $ErrorActionPreference = 'Stop'
    } else { Write-Host "  SKIP schema validation (python not found)" }
    Write-Host "    BOM saved to $T\bom.json"
}

Write-Host "== inventory-hardware" -ForegroundColor Cyan
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Envelope (Exe qhagent.exe -c $cfg invoke inventory-hardware collect)
if ($r -and $r.status -eq 'ok') { Ok "hardware collect ok ($($sw.ElapsedMilliseconds) ms)" } else { Ko "hardware collect" "$($r.status) $($r.error)"; $r = $null }
if ($r) {
    $hb = $r.output
    [System.IO.File]::WriteAllText("$T\hw-bom.json", ($hb | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding $false))
    function Props($c) { $h = @{}; foreach ($p in @($c.properties)) { if ($p) { $h[$p.name] = $p.value } }; return $h }
    function Norm($s) { if ($null -eq $s) { return $null }; $t = (("$s" -replace '\s+', ' ').Trim()); if ($t) { $t } else { $null } }
    # SMBIOS placeholders: the plugin reports them as absent (same list as model.rs, main entries)
    $ph = @('to be filled by o.e.m.','to be filled by oem','default string','system serial number','system manufacturer','system product name',
            'system version','not specified','not available','not applicable','none','n/a','o.e.m.','oem','unknown','0123456789','123456789',
            '00000000-0000-0000-0000-000000000000','ffffffff-ffff-ffff-ffff-ffffffffffff','03000200-0400-0500-0006-000700080009')
    function Same($what, $ours, $truth) {
        if ($truth -and ($ph -contains "$(Norm $truth)".ToLower() -or (Norm $truth) -match '^([0-9.\-])\1{3,}$')) { $truth = $null }
        if ((Norm $ours) -eq (Norm $truth)) { Ok "$what = $(Norm $ours)" } else { Ko $what "ours='$ours' truth='$truth'" } }
    $dp = Props $hb.metadata.component
    $byClass = @{}; foreach ($c in @($hb.components)) { $k = (Props $c)['qh:hw:class']; if (-not $byClass[$k]) { $byClass[$k] = @() }; $byClass[$k] += $c }
    if ($r -and $bom -and $hb.metadata.component.'bom-ref' -eq $bom.metadata.component.'bom-ref') { Ok "device bom-ref matches software BOM ($($hb.metadata.component.'bom-ref'))" } elseif ($bom) { Ko "device bom-ref" "$($hb.metadata.component.'bom-ref') vs $($bom.metadata.component.'bom-ref')" }
    # independent ground truth
    $cs  = Get-CimInstance Win32_ComputerSystem
    $csp = Get-CimInstance Win32_ComputerSystemProduct
    $bio = Get-CimInstance Win32_BIOS
    Same "vendor" $dp['qh:hw:vendor'] $cs.Manufacturer
    Same "model"  $dp['qh:hw:model']  $cs.Model
    Same "serial" $dp['qh:hw:serial'] $csp.IdentifyingNumber
    Same "uuid"   $dp['qh:hw:uuid']   ("$($csp.UUID)".ToLower())
    Same "memory bytes" $dp['qh:hw:memory-bytes'] "$($cs.TotalPhysicalMemory)"
    Same "firmware version" (@($byClass['firmware'])[0]).version $bio.SMBIOSBIOSVersion
    $threads = 0; foreach ($c in @($byClass['cpu'])) { $threads += [int](Props $c)['qh:cpu:threads'] }
    Same "cpu threads" $threads $cs.NumberOfLogicalProcessors
    $uc = (Props (@($byClass['cpu'])[0]))['qh:cpu:microcode']
    if ($uc) { Ok "CPU microcode revision read ($uc)" } else { Ko "CPU microcode" "missing - see warnings below" }
    $pd = @(Get-PhysicalDisk)
    $ours = @($byClass['disk'] | ForEach-Object { "$((Props $_)['qh:disk:device'])=$((Props $_)['qh:disk:size-bytes'])" } | Sort-Object)
    $truth = @($pd | ForEach-Object { "$($_.DeviceId)=$($_.Size)" } | Sort-Object)
    Same "disks (id=size)" ($ours -join ' ') ($truth -join ' ')
    $na = @(Get-NetAdapter -Physical | Where-Object { $_.MacAddress -and $_.InterfaceDescription -notlike '*Bluetooth*' } | ForEach-Object { ($_.MacAddress -replace '-', ':').ToLower() } | Sort-Object)
    $om = @($byClass['nic'] | ForEach-Object { (Props $_)['qh:nic:mac'] } | Sort-Object)
    $missing = @($na | Where-Object { $om -notcontains $_ })
    if ($missing.Count -eq 0) { Ok "every Get-NetAdapter -Physical MAC is in the BOM ($($om.Count) NICs)" } else { Ko "NICs" "missing $($missing -join ', ') (BOM: $($om -join ', '))" }
    $batTruth = @(Get-CimInstance Win32_PortableBattery).Count -gt 0
    Same "internal battery" $dp['qh:hw:battery'] ("$batTruth".ToLower())
    Write-Host "    form factor: $($dp['qh:hw:form-factor']) (source: $($dp['qh:hw:form-factor-source']), chassis: $($dp['qh:hw:chassis-type']))"
    $sbTruth = $null; try { $sbTruth = Confirm-SecureBootUEFI } catch {}
    if ($null -ne $sbTruth) { Same "secure boot" $dp['qh:hw:secure-boot'] $(if ($sbTruth) { 'enabled' } else { 'disabled' }) }
    $tpm = $null; try { $tpm = Get-Tpm } catch {}
    if ($tpm -and $tpm.TpmPresent) { if ($byClass['tpm']) { Ok "TPM reported ($((@($byClass['tpm'])[0]).name) fw $((@($byClass['tpm'])[0]).version))" } else { Ko "TPM" "present but not in BOM" } }
    Write-Host "    $($hb.metadata.component.description) [$($dp['qh:hw:form-factor'])] cpu=$((@($byClass['cpu'])[0]).name) ucode=$((Props (@($byClass['cpu'])[0]))['qh:cpu:microcode']) dimms=$(@($byClass['memory']).Count)"
    $warn = @($hb.metadata.properties | Where-Object name -eq 'qh:warning' | ForEach-Object value)
    if ($warn.Count) { Write-Host "    warnings: $($warn -join ' | ')" -ForegroundColor Yellow }
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) {
        $ErrorActionPreference = 'Continue'
        $v = & python (Join-Path $Root 'scripts\validate-bom.py') "$T\hw-bom.json" 2>&1
        if ($LASTEXITCODE -eq 0) { Ok "hardware BOM valid against CycloneDX 1.6 schema" } elseif ("$v" -like '*No module named*') { Write-Host "  SKIP schema validation" } else { Ko "hardware CycloneDX schema" "$v" }
        $ErrorActionPreference = 'Stop'
    }
    Write-Host "    BOM saved to $T\hw-bom.json"
}

Write-Host "== patch-os" -ForegroundColor Cyan
# 1) offline scan (last WUA scan, fast) compared with the same search made here + Get-HotFix
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os scan --params '{\"online\":false}')
if ($r -and $r.status -eq 'failed' -and $r.error -like '*never searched*') {
    Ok "offline scan on a host that never searched: says so"
    Exe qhagent.exe -c $cfg invoke patch-os scan | Out-Null   # online: now there is something to read
    $r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os scan --params '{\"online\":false}')
}
if ($r -and $r.status -eq 'ok' -and $r.output.schema -eq 'qh-patch-scan/1' -and $r.output.manager -eq 'wua') { Ok "offline scan ok ($($sw.ElapsedMilliseconds) ms)" } else { Ko "offline scan" "$($r.status) $($r.error)"; $r = $null }
if ($r) {
    $ps = $r.output
    [System.IO.File]::WriteAllText("$T\patch-offline.json", ($ps | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false))
    $q = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $q.Online = $false
    $res = $q.Search('IsInstalled=0 and IsHidden=0')
    $tIds = @($res.Updates | ForEach-Object { $_.Identity.UpdateID } | Sort-Object)
    $oIds = @($ps.updates | ForEach-Object { $_.update_id } | Sort-Object)
    if (($tIds -join ',') -eq ($oIds -join ',')) { Ok "same updates as an independent WUA search ($($oIds.Count))" } else { Ko "update list" "ours $($oIds.Count) vs $($tIds.Count)" }
    $secGuid = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
    $tSec = @($res.Updates | Where-Object { ($_.Categories | ForEach-Object { "$($_.CategoryID)".ToLower() }) -contains $secGuid -or $_.MsrcSeverity -or @($_.CveIDs).Count }).Count
    if ($ps.summary.security -eq $tSec) { Ok "security updates: $tSec" } else { Ko "security count" "ours $($ps.summary.security) vs $tSec" }
    $hot = @(Get-HotFix | ForEach-Object { $_.HotFixID })
    $bad = @($ps.updates | ForEach-Object { $_.kb } | Where-Object { $_ -and $hot -contains $_ })
    if ($bad.Count -eq 0) { Ok "no update reported missing is installed (Get-HotFix: $($hot.Count) KB)" } else { Ko "missing vs installed" "$($bad -join ', ') already installed" }
    $rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
          [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
    if ($ps.reboot.required -eq $rb) { Ok "reboot required = $rb ($($ps.reboot.reasons -join ','))" } else { Ko "reboot" "ours $($ps.reboot.required) vs $rb" }
    Write-Host "    service=$($ps.metadata.service) last search=$($ps.metadata.refreshed) (age $([int]($ps.metadata.age_secs/3600)) h) auto-update=$($ps.auto_update.enabled) last install=$($ps.metadata.last_install_success)"
    $ps.updates | Select-Object -First 10 | ForEach-Object { Write-Host ("      {0,-12} sec={1,-5} {2,-9} {3}" -f $_.name, $_.security, $_.severity, ("$($_.title)".Substring(0, [Math]::Min(70, "$($_.title)".Length)))) }
}
# 2) online search against the update service (can take minutes)
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os scan)
if ($r -and $r.status -eq 'ok' -and -not $r.output.metadata.stale) { Ok "online scan ok: $($r.output.summary.total) updates, $($r.output.summary.security) security ($([int]($sw.ElapsedMilliseconds/1000)) s)" } else { Ko "online scan" "$($r.status) $($r.error)" }
if ($r) { [System.IO.File]::WriteAllText("$T\patch.json", ($r.output | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false)); Write-Host "    scan saved to $T\patch.json" }
$r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os scan --params '{\"server\":\"evil\"}')
if ($r -and $r.status -eq 'failed' -and $r.error -like '*server*') { Ok "invalid params rejected" } else { Ko "invalid params" "$($r.status) $($r.error)" }

Write-Host "== patch-os diagnose / patch-os-apply" -ForegroundColor Cyan
function Toml([bool]$mutating, [bool]$caps) {
    $c = if ($caps) { "`nallowed_capabilities = [""fs.read"", ""fs.write"", ""proc.exec"", ""registry.read"", ""registry.write"", ""wua.read"", ""wua.install"", ""pkg.install"", ""pkg.remove"", ""net.outbound"", ""service.control"", ""system.reboot"", ""wmi.read""]" } else { '' }
    # PowerShell variables are case-insensitive: a local $t here would hide the test dir $T
    $body = $toml -replace 'allow_mutating = false', "allow_mutating = $("$mutating".ToLower())"
    [System.IO.File]::WriteAllText("$T\agent.toml", "$body$c", (New-Object System.Text.UTF8Encoding $false))
}
$script:jn = 0
function ApplyJob($action, $paramsJson) {
    $script:jn++; $f = "$T\apply$($script:jn).json"
    Exe qhctl.exe sign-job --key "$T\keys\jobs.key" --agent test01.site1 --plugin patch-os-apply --action $action --params $paramsJson --ttl 4h --out $f | Out-Null
    return (Envelope (Exe qhagent.exe -c $cfg apply-job $f))
}
function ShowRepair($o) {
    Write-Host "    outcome=$($o.outcome) levels=$($o.levels_run -join ',') next=$($o.next_level) reboot=$($o.reboot_required)"
    foreach ($st in @($o.steps)) { if ($st) { Write-Host ("      L{0} {1,-40} {2} {3} {4}" -f $st.level, $st.action, $(if ($st.ok) { 'ok ' } else { 'ERR' }), "$($st.detail)".Substring(0, [Math]::Min(80, "$($st.detail)".Length)), $st.backup) } }
}
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os diagnose --params '{\"search_timeout_secs\":300}')
if ($r -and $r.status -eq 'ok') {
    $d = $r.output
    Ok "diagnose ok ($([int]($sw.ElapsedMilliseconds/1000)) s): healthy=$($d.healthy) recommended_level=$($d.recommended_level) not verified: $(@($d.unverified) -join ',')"
    foreach ($f in @($d.findings)) { if ($f) { Write-Host "      $($f.fault) L$($f.level) $($f.code) $($f.evidence)" -ForegroundColor Yellow } }
    Write-Host "    search: $($d.checks.search) | image: $($d.checks.'image-health') | reboot: $($d.checks.'reboot-pending')"
    $svcTruth = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv').Start
    if ($d.checks.'service:wuauserv' -like "start=$svcTruth *") { Ok "wuauserv start type matches registry ($svcTruth)" } else { Ko "wuauserv start type" "$($d.checks.'service:wuauserv') vs $svcTruth" }
} else { Ko "diagnose" "$($r.status) $($r.error)" }
Toml $true $false
$r = ApplyJob 'repair' '{\"max_level\":1}'
if ($r -and $r.status -eq 'rejected' -and $r.error -like '*not loaded*') { Ok "patch-os-apply not loaded without capability grant" } else { Ko "capability grant" "$($r.status) $($r.error)" }
Toml $false $true
$r = ApplyJob 'repair' '{\"max_level\":1}'
if ($r -and $r.status -eq 'rejected' -and $r.error -like '*host policy*') { Ok "repair job blocked by allow_mutating=false" } else { Ko "allow_mutating" "$($r.status) $($r.error)" }
Toml $true $true
$r = Envelope (Exe qhagent.exe -c $cfg invoke patch-os-apply repair)
if ($r -and $r.status -eq 'rejected') { Ok "repair from local CLI rejected" } else { Ko "repair from CLI" "$($r.status)" }
$r = ApplyJob 'repair' '{\"max_level\":1,\"search_timeout_secs\":300}'
if ($r -and $r.status -eq 'ok' -and @('healthy','fixed') -contains $r.output.outcome) { Ok "repair via signed job: $($r.output.outcome)"; ShowRepair $r.output } else { Ko "repair via job" "$($r.status) $($r.error) $($r.output.outcome)"; if ($r.output) { ShowRepair $r.output } }
if ($Faults) {
    & "$env:SystemRoot\System32\sc.exe" config wuauserv start= disabled | Out-Null
    Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
    $r = ApplyJob 'repair' '{\"search_timeout_secs\":300}'
    $start = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv').Start
    if ($r -and $r.output.outcome -eq 'fixed' -and @($r.output.before.findings | Where-Object { $_.fault -eq 'service-disabled' }).Count -gt 0 -and $start -eq 3) { Ok "fault: disabled wuauserv detected and fixed (Start=$start)" } else { Ko "fault: disabled wuauserv" "$($r.status) $($r.error) outcome=$($r.output.outcome) Start=$start" }
    if ($r.output) { ShowRepair $r.output }
    $byUs = @($r.output.steps | Where-Object { $_.action -like 'enable service wuauserv*' -and $_.ok }).Count -gt 0
    $found = @($r.output.steps | Where-Object { $_.action -like 'service start types*' } | ForEach-Object { $_.detail })
    Write-Host "    re-enabled by: $(if ($byUs) { 'patch-os-apply (sc config)' } else { "Windows itself before level 1 (Update Medic Service); found: $found" })"
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv').Start -eq 4) { & "$env:SystemRoot\System32\sc.exe" config wuauserv start= demand | Out-Null; Write-Host "    (wuauserv restored by the test)" -ForegroundColor Yellow }
}
if ($Reset) {
    $r = ApplyJob 'repair' '{\"start_level\":2,\"max_level\":2,\"force\":true,\"search_timeout_secs\":300}'
    $baks = @(Get-ChildItem "$env:SystemRoot\SoftwareDistribution" -Directory -Filter 'DataStore.qh-bak-*') + @(Get-ChildItem "$env:SystemRoot\System32" -Directory -Filter 'catroot2.qh-bak-*')
    $l2 = @($r.output.steps | Where-Object { $_ -and $_.level -eq 2 })
    $l2bad = @($l2 | Where-Object { -not $_.ok })
    $renamed = @($l2 | Where-Object { $_.action -like 'rename *' -and $_.backup })
    if ($r -and $r.output.outcome -eq 'fixed' -and $baks.Count -ge 2 -and $l2bad.Count -eq 0 -and $renamed.Count -ge 2) { Ok "level-2 components reset: all $($l2.Count) steps ok, $($renamed.Count) folders renamed, Windows Update works afterwards" }
    else { Ko "level-2 reset" "$($r.status) $($r.error) outcome=$($r.output.outcome) backups=$($baks.Count) failed-steps=$($l2bad.Count) renamed-in-report=$($renamed.Count)" }
    if ($r.output) { ShowRepair $r.output }
}
if ($Install) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = ApplyJob 'install' '{\"select\":\"security\"}'
    if ($r -and $r.status -eq 'ok' -and @('ok','nothing-to-do') -contains $r.output.outcome) { Ok "install security updates: $($r.output.outcome) ($([int]($sw.ElapsedMilliseconds/1000)) s), reboot required $($r.output.reboot_required)" } else { Ko "install" "$($r.status) $($r.error) $($r.output.outcome)" }
    foreach ($i in @($r.output.items)) { if ($i) { Write-Host "      $($i.result) $($i.name) $($i.code) $($i.detail)" } }
    $hot = @(Get-HotFix | ForEach-Object { $_.HotFixID })
    $miss = @($r.output.items | Where-Object { $_.result -eq 'installed' -and $_.kb } | ForEach-Object { @($_.kb)[0] } | Where-Object { $hot -notcontains $_ })
    if ($miss.Count -eq 0) { Ok "every KB reported installed is in Get-HotFix (or pending reboot)" } else { Write-Host "    not yet in Get-HotFix (often until reboot): $($miss -join ', ')" -ForegroundColor Yellow }
    [System.IO.File]::WriteAllText("$T\install.json", ($r | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false))
}
Write-Host "== pkg" -ForegroundColor Cyan
# Sign a pkg job; params as a hashtable written to a file (--params @file: no native-argument quoting of paths)
function PkgJob($action, $params) {
    $script:jn++; $f = "$T\pkg$($script:jn).json"; $pf = "$T\pkg$($script:jn).params.json"
    [System.IO.File]::WriteAllText($pf, ($params | ConvertTo-Json -Compress -Depth 10), (New-Object System.Text.UTF8Encoding $false))
    Exe qhctl.exe sign-job --key "$T\keys\jobs.key" --agent test01.site1 --plugin pkg --action $action --params "@$pf" --ttl 4h --out $f | Out-Null
    return (Envelope (Exe qhagent.exe -c $cfg apply-job $f))
}
function Rules($o) { (@($o.violations) | ForEach-Object { $_.rule }) -join ',' }
$dummy = [ordered]@{ name = 'qhtest'; installer = [ordered]@{ url = 'https://repo.invalid/qhtest.msi'; sha256 = ('ab' * 32); kind = 'msi' }; detect = [ordered]@{ type = 'msi-product-code'; code = '{6F2C0D1E-5A3B-4C8D-9E7F-0A1B2C3D4E51}' } }
Toml $true $false
$r = PkgJob 'install' ([ordered]@{ packages = @($dummy) })
if ($r -and $r.status -eq 'rejected' -and $r.error -like '*not loaded*') { Ok "pkg not loaded without capability grant" } else { Ko "pkg capability grant" "$($r.status) $($r.error)" }
Toml $true $true
$r = Envelope (Exe qhagent.exe -c $cfg invoke pkg install --params '{\"packages\":[\"x\"]}')
if ($r -and $r.status -eq 'rejected') { Ok "pkg install from local CLI rejected" } else { Ko "pkg from CLI" "$($r.status)" }
Remove-Item "$T\pkg-policy.toml" -ErrorAction SilentlyContinue
$r = PkgJob 'install' ([ordered]@{ packages = @($dummy) })
if ($r -and $r.status -eq 'rejected' -and $r.output.outcome -eq 'rejected' -and (Rules $r.output) -eq 'policy') { Ok "install without host policy refused (fail closed)" } else { Ko "no policy" "$($r.status) $($r.error) $($r.output.outcome) $(Rules $r.output)" }
$bad = [ordered]@{ name = 'qhtest'; installer = [ordered]@{ url = 'http://repo.invalid/qhtest.msi'; sha256 = ('ab' * 32); kind = 'msi' }; detect = $dummy.detect }
$r = PkgJob 'install' ([ordered]@{ packages = @($bad) })
if ($r -and $r.status -eq 'failed' -and $r.error -like '*https*') { Ok "installer over plain http rejected" } else { Ko "http installer" "$($r.status) $($r.error)" }

if ($Pkg) {
    # A minimal per-machine MSI built with the Windows Installer COM API: one registry value, no files.
    function New-TestMsi([string]$Path, [string]$ProductCode, [string]$Version) {
        if (Test-Path $Path) { Remove-Item $Path -Force }
        $inst = New-Object -ComObject WindowsInstaller.Installer
        $db = $inst.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $inst, @($Path, 3))
        function Sql([string]$q) {
            $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($q))
            [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)
            [void]$v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null)
        }
        Sql 'CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)'
        Sql 'CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)'
        Sql 'CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)'
        Sql 'CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)'
        Sql 'CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)'
        Sql 'CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)'
        Sql 'CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
        # RegisterProduct registers the source list and reads Media even when the package has no files
        Sql 'CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)'
        $props = [ordered]@{ ProductCode = $ProductCode; ProductName = 'qhagent test package'; ProductVersion = $Version; Manufacturer = 'Qhawaq';
                             ProductLanguage = '1033'; UpgradeCode = '{6F2C0D1E-5A3B-4C8D-9E7F-0A1B2C3D4E50}'; ALLUSERS = '1'; ARPNOMODIFY = '1' }
        foreach ($k in $props.Keys) { Sql ("INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('{0}', '{1}')" -f $k, $props[$k]) }
        Sql "INSERT INTO ``Directory`` (``Directory``, ``DefaultDir``) VALUES ('TARGETDIR', 'SourceDir')"
        Sql "INSERT INTO ``Media`` (``DiskId``, ``LastSequence``) VALUES (1, 0)"
        Sql "INSERT INTO ``Component`` (``Component``, ``ComponentId``, ``Directory_``, ``Attributes``, ``KeyPath``) VALUES ('QhTest', '{6F2C0D1E-5A3B-4C8D-9E7F-0A1B2C3D4E52}', 'TARGETDIR', 4, 'QhTestReg')"
        Sql "INSERT INTO ``Feature`` (``Feature``, ``Title``, ``Level``, ``Attributes``) VALUES ('Main', 'Main', 1, 0)"
        Sql "INSERT INTO ``FeatureComponents`` (``Feature_``, ``Component_``) VALUES ('Main', 'QhTest')"
        Sql ("INSERT INTO ``Registry`` (``Registry``, ``Root``, ``Key``, ``Name``, ``Value``, ``Component_``) VALUES ('QhTestReg', 2, 'Software\Qhawaq\qhagent-test', 'Version', '{0}', 'QhTest')" -f $Version)
        $seq = [ordered]@{ CostInitialize = 800; FileCost = 900; CostFinalize = 1000; InstallValidate = 1400; InstallInitialize = 1500; ProcessComponents = 1600;
                           UnpublishFeatures = 1800; RemoveRegistryValues = 2600; WriteRegistryValues = 5000; RegisterUser = 6000; RegisterProduct = 6100;
                           PublishFeatures = 6300; PublishProduct = 6400; InstallFinalize = 6600 }
        foreach ($k in $seq.Keys) { Sql ("INSERT INTO ``InstallExecuteSequence`` (``Action``, ``Sequence``) VALUES ('{0}', {1})" -f $k, $seq[$k]) }
        $si = $db.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $db, @(20))
        foreach ($p in @(@(2, 'Installation Database'), @(3, 'qhagent test package'), @(4, 'Qhawaq'), @(7, 'Intel;1033'), @(9, ([guid]::NewGuid().ToString('B').ToUpper())), @(14, 200), @(15, 2))) {
            [void]$si.GetType().InvokeMember('Property', 'SetProperty', $null, $si, $p)
        }
        [void]$si.GetType().InvokeMember('Persist', 'InvokeMethod', $null, $si, $null)
        [void]$db.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $db, $null)
        foreach ($o in $si, $db, $inst) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    }
    $PC = '{6F2C0D1E-5A3B-4C8D-9E7F-0A1B2C3D4E51}'
    $arp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$PC"
    $installed = { (Test-Path $arp) -or (Test-Path "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\$PC") }
    if (& $installed) { Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/x $PC /qn /norestart" -Wait; Write-Host "    (leftover test package removed)" -ForegroundColor Yellow }
    New-Item -ItemType Directory -Force "$T\repo", "$T\rogue", "$T\public" | Out-Null
    $msi = "$T\repo\qhtest-1.0.0.msi"
    try { New-TestMsi $msi $PC '1.0.0'; Ok "test MSI built with the Windows Installer API ($((Get-Item $msi).Length) bytes)" } catch { Ko "test MSI" $_.Exception.Message }
    Copy-Item $msi "$T\rogue\"; Copy-Item $msi "$T\public\"
    $sha = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
    $pol = "[internal]`nwin_sources = ['$T\repo\']`n[public]`nwin_sources = ['$T\public\']`n"
    [System.IO.File]::WriteAllText("$T\pkg-policy.toml", $pol, (New-Object System.Text.UTF8Encoding $false))
    function Spec($path, $detect) { [ordered]@{ name = 'qhtest'; installer = [ordered]@{ path = $path; sha256 = $sha; kind = 'msi' }; detect = $detect } }
    $byCode = [ordered]@{ type = 'msi-product-code'; code = $PC }
    $byName = [ordered]@{ type = 'uninstall'; display_name = 'qhagent test package'; version = '1.0' }
    $cacheFile = "$env:ProgramData\qhagent\pkg-cache\$sha.msi"

    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec $msi $byCode); dry_run = $true })
    if ($r.output.outcome -eq 'planned' -and $r.output.plan[0].op -eq 'install' -and -not (& $installed)) { Ok "dry run: planned install, nothing installed" } else { Ko "dry run" "$($r.status) $($r.error) $($r.output.outcome) $(Rules $r.output)" }
    $wrong = Spec $msi $byCode; $wrong.installer.sha256 = ('0' * 64)
    $r = PkgJob 'install' ([ordered]@{ packages = @($wrong) })
    if ($r.output.outcome -eq 'rejected' -and (Rules $r.output) -eq 'integrity' -and -not (& $installed)) { Ok "SHA-256 mismatch: rejected, nothing installed" } else { Ko "hash mismatch" "$($r.status) $($r.error) $($r.output.outcome) $(Rules $r.output)" }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec "$T\rogue\qhtest-1.0.0.msi" $byCode) })
    if ($r.output.outcome -eq 'rejected' -and (Rules $r.output) -eq 'origin-not-allowed' -and -not (& $installed)) { Ok "installer from a location the policy does not allow: rejected (not even copied)" } else { Ko "rogue location" "$($r.output.outcome) $(Rules $r.output)" }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec $msi $byCode) })
    $regv = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Qhawaq\qhagent-test' -ErrorAction SilentlyContinue).Version
    if ($r.output.outcome -eq 'ok' -and $r.output.items[0].result -eq 'installed' -and $r.output.items[0].after -eq '1.0.0' -and (& $installed) -and $regv -eq '1.0.0') { Ok "MSI installed from the internal location (ARP entry and registry value present)" } else { Ko "install" "$($r.status) $($r.error) $($r.output.outcome) $(Rules $r.output) reg=$regv"; $r.output.log_tail | ForEach-Object { Write-Host "      $_" } }
    if (-not (Test-Path $cacheFile)) { Ok "staged installer removed after the job" } else { Ko "cache cleanup" "$cacheFile still there" }
    $sids = @((Get-Acl "$env:ProgramData\qhagent\pkg-cache").Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
    if (($sids | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_ }).Count -eq 0) { Ok "cache directory: SYSTEM and Administrators only ($($sids -join ', '))" } else { Ko "cache ACL" ($sids -join ', ') }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec $msi $byCode) })
    if ($r.output.outcome -eq 'nothing-to-do' -and $r.output.items[0].result -eq 'already-installed') { Ok "install again: already-installed" } else { Ko "install again" "$($r.output.outcome)" }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec $msi $byName) })
    if ($r.output.outcome -eq 'nothing-to-do' -and $r.output.items[0].before -eq '1.0.0') { Ok "detection by Uninstall entry and minimum version 1.0: already-installed" } else { Ko "uninstall detection" "$($r.output.outcome) before=$($r.output.items[0].before)" }
    $r = PkgJob 'remove' ([ordered]@{ packages = @([ordered]@{ name = 'qhtest'; detect = $byCode }) })
    if ($r.output.outcome -eq 'ok' -and $r.output.items[0].result -eq 'removed' -and -not (& $installed)) { Ok "removed with msiexec /x {ProductCode}" } else { Ko "remove" "$($r.status) $($r.error) $($r.output.outcome) $(Rules $r.output)"; $r.output.log_tail | ForEach-Object { Write-Host "      $_" } }
    $r = PkgJob 'remove' ([ordered]@{ packages = @([ordered]@{ name = 'qhtest'; detect = $byCode }) })
    if ($r.output.outcome -eq 'nothing-to-do' -and $r.output.items[0].result -eq 'not-installed') { Ok "remove again: not-installed" } else { Ko "remove again" "$($r.output.outcome)" }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec "$T\public\qhtest-1.0.0.msi" $byCode) })
    if ($r.output.outcome -eq 'rejected' -and (Rules $r.output) -eq 'origin-not-allowed') { Ok "public location with source internal: rejected" } else { Ko "public/internal" "$($r.output.outcome) $(Rules $r.output)" }
    $r = PkgJob 'install' ([ordered]@{ packages = @(Spec "$T\public\qhtest-1.0.0.msi" $byCode); source = 'public' })
    if ($r.output.outcome -eq 'ok' -and $r.output.emergency -and @($r.output.findings).Count -eq 1 -and (& $installed)) { Ok "emergency install from the public location (finding reported)" } else { Ko "public install" "$($r.output.outcome) $(Rules $r.output)" }
    # another product declares that it uses the package, as Visual Studio does with .NET
    $dep = 'HKLM:\SOFTWARE\Classes\Installer\Dependencies\qhagent-test'
    New-Item -Force "$dep\Dependents\other-product" | Out-Null; Set-Item $dep $PC
    $r = PkgJob 'remove' ([ordered]@{ packages = @([ordered]@{ name = 'qhtest'; detect = $byName }); dry_run = $true })
    if ($r.status -eq 'rejected' -and $r.error -like '*used by other-product*ignore_dependents*' -and (& $installed)) { Ok "package used by another product: removal refused already in the dry run" } else { Ko "dependents" "$($r.status) $($r.error) $($r.output.outcome)" }
    $r = PkgJob 'remove' ([ordered]@{ packages = @([ordered]@{ name = 'qhtest'; detect = $byName }); ignore_dependents = $true })
    Remove-Item -Recurse -Force $dep
    if ($r.output.outcome -eq 'ok' -and -not (& $installed)) { Ok "removed through the Uninstall entry, with ignore_dependents" } else { Ko "remove by name" "$($r.output.outcome) $(Rules $r.output)"; $r.output.log_tail | ForEach-Object { Write-Host "      $_" } }
    if (& $installed) { Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/x $PC /qn /norestart" -Wait }
}
Toml $false $false

Write-Host "== audit" -ForegroundColor Cyan
if ((Exe qhagent.exe -c $cfg audit-verify) -like '*audit chain OK*') { Ok "audit chain intact" } else { Ko "audit" "verify failed" }

[Console]::OutputEncoding = $origEnc
Write-Host ""
Write-Host "RESULT: $script:pass passed, $script:fail failed" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
exit [int]($script:fail -gt 0)
