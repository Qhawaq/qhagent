# test-windows-service.ps1 - the qhagent Windows service, from installation to removal.
# Run from an ELEVATED prompt in the project root, after: cargo build --release --workspace
#   powershell -ExecutionPolicy Bypass -File .\scripts\test-windows-service.ps1 [-Bin DIR]
# It refuses to run if the qhagent service already exists: a real installation is never touched.
# It uses its own directories (qhagent-test in Program Files and ProgramData) and removes them.
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
param([string]$Bin, [switch]$Keep)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandArgumentPassing = 'Legacy' }
$Root = Split-Path -Parent $PSScriptRoot
$B    = if ($Bin) { (Resolve-Path $Bin).Path } else { Join-Path $Root 'target\release' }
$P    = Join-Path $env:ProgramFiles 'qhagent-test'
$D    = Join-Path $env:ProgramData 'qhagent-test'
$Bad  = Join-Path $env:SystemDrive '\qhagent-insecure-test'
$K    = Join-Path $env:TEMP 'qh-service-keys'
$script:pass = 0; $script:fail = 0
function Ok($m)     { $script:pass++; Write-Host "  PASS $m" -ForegroundColor Green }
function Ko($m, $w) { $script:fail++; Write-Host "  FAIL $m ($w)" -ForegroundColor Red }
# Run an exe: stdout and stderr together, exit code in $script:code, never throw.
function Run([string]$exe) {
    $ErrorActionPreference = 'Continue'
    $out = & $exe @args 2>&1 | ForEach-Object { "$_" }
    $script:code = $LASTEXITCODE
    return ($out -join "`n")
}
function State { (Get-CimInstance Win32_Service -Filter "Name='qhagent'").State }
function WaitFor([int]$secs, [scriptblock]$cond) {
    $t = [Diagnostics.Stopwatch]::StartNew()
    while ($t.Elapsed.TotalSeconds -lt $secs) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}
function Sids([string]$path) {
    @((Get-Acl -LiteralPath $path).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an administrator prompt' }
if (Get-Service qhagent -ErrorAction SilentlyContinue) { throw 'The qhagent service already exists on this computer: test not run' }
$plugins = 'hello', 'inventory-software', 'inventory-hardware', 'patch-os'
foreach ($e in @('qhagent', 'qhctl') + ($plugins | ForEach-Object { "qh-plugin-$_" })) {
    if (-not (Test-Path "$B\$e.exe")) { throw "Missing $B\$e.exe" }
}
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion)"

try {
    foreach ($x in $P, $D, $Bad, $K) { if (Test-Path $x) { Remove-Item -Recurse -Force $x } }
    New-Item -ItemType Directory -Force "$P\plugins", $D, $Bad, $K | Out-Null
    Copy-Item "$B\qhagent.exe" $P
    Run "$B\qhctl.exe" keygen "$K\plugins" | Out-Null
    foreach ($n in $plugins) {
        Copy-Item "$B\qh-plugin-$n.exe" "$P\plugins"
        Run "$B\qhctl.exe" sign-plugin --key "$K\plugins.key" --manifest "$Root\plugins\qh-plugin-$n\packaging\$n.manifest.template.json" `
            --binary "windows=$P\plugins\qh-plugin-$n.exe" --dir "$P\plugins" | Out-Null
    }
    $toml = "agent_id = ""test01.site1""`nstate_dir = '$D\state'`nplugin_dir = '$P\plugins'`n[trust]`nplugin_keys = [""$((Get-Content "$K\plugins.pub" -Raw).Trim())""]`n" +
            "[plugins]`nenabled = [""$($plugins -join '", "')""]`n" +
            "[[schedule]]`nplugin = ""hello""`naction = ""ping""`nevery = ""1h""`n" +
            "[[schedule]]`nplugin = ""inventory-software""`naction = ""collect""`nevery = ""1h""`n" +
            "[[schedule]]`nplugin = ""inventory-hardware""`naction = ""collect""`nevery = ""1h""`n" +
            "[[schedule]]`nplugin = ""patch-os""`naction = ""scan""`nevery = ""1h""`n"
    [IO.File]::WriteAllText("$D\agent.toml", $toml, (New-Object Text.UTF8Encoding $false))
    $A = "$P\qhagent.exe"; $cfg = "$D\agent.toml"; $log = "$D\logs\qhagent.log"

    Write-Host '== installation' -ForegroundColor Cyan
    Copy-Item "$B\qhagent.exe" $Bad
    $o = Run icacls $Bad /grant '*S-1-5-32-545:(OI)(CI)M'
    $o = Run "$Bad\qhagent.exe" -c $cfg service install
    if ($code -ne 0 -and $o -match 'writable by|owned by' -and -not (Get-Service qhagent -ErrorAction SilentlyContinue)) { Ok 'program in a directory users can change: refused' } else { Ko 'insecure program directory' $o }
    $o = Run $A -c $cfg service install --start
    if ($code -eq 0 -and (State) -eq 'Running') { Ok 'service installed and running' } else { Ko 'install' $o; if (Test-Path $log) { Get-Content $log | Write-Host } }
    $s = Get-CimInstance Win32_Service -Filter "Name='qhagent'"
    if ($s.StartName -eq 'LocalSystem' -and $s.StartMode -eq 'Auto') { Ok 'account LocalSystem, automatic start' } else { Ko 'service settings' "$($s.StartName) $($s.StartMode)" }
    $others = @(Sids $D | Where-Object { @('S-1-5-18', 'S-1-5-32-544', $me.Identity.User.Value) -notcontains $_ })
    if ($others.Count -eq 0) { Ok 'configuration directory closed to users' } else { Ko 'configuration directory' ($others -join ', ') }
    $o = Run $A -c $cfg service install
    if ($code -eq 0) { Ok 'installing again updates the service' } else { Ko 'install again' $o }

    Write-Host '== plugins run by the service, with a write-restricted SYSTEM token' -ForegroundColor Cyan
    # patch-os searches online: it can take minutes
    [void](WaitFor 480 { @(Get-ChildItem "$D\state\spool" -Filter *.json -ErrorAction SilentlyContinue).Count -ge $plugins.Count })
    $res = @{}
    foreach ($f in @(Get-ChildItem "$D\state\spool" -Filter *.json -ErrorAction SilentlyContinue)) { $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json; $res[$j.plugin] = $j }
    foreach ($n in $plugins) {
        $j = $res[$n]
        if ($j -and $j.status -eq 'ok') { Ok "$n ok ($([int]([datetime]$j.finished_at - [datetime]$j.started_at).TotalMilliseconds) ms)" }
        else { Ko $n "$($j.status) $($j.error)"; @($j.logs) | Select-Object -Last 5 | ForEach-Object { Write-Host "      $($_.message)" } }
    }
    $u = $res['patch-os'].output
    if ($u) { Write-Host "      updates: $($u.summary.total) available, $($u.summary.security) security, reboot required: $($u.reboot.required)" }
    $sw = $res['inventory-software'].output
    if ($sw) {
        $n = @($sw.components | Where-Object { @($_.properties | Where-Object { $_.name -eq 'qh:source' -and $_.value -eq 'registry' }).Count }).Count
        $hot = @($sw.components | ForEach-Object { $_.properties } | Where-Object { $_.name -eq 'qh:windows:hotfix' }).Count
        if ($n -gt 0 -and $hot -gt 0) { Ok "software inventory: $n programs, $hot hotfixes" } else { Ko 'software inventory' "$n programs, $hot hotfixes" }
        $sw.metadata.properties | Where-Object { $_.name -eq 'qh:warning' } | ForEach-Object { Write-Host "      warning: $($_.value)" -ForegroundColor Yellow }
    }
    $hw = $res['inventory-hardware'].output
    if ($hw) {
        $cs = Get-CimInstance Win32_ComputerSystem
        $m = @($hw.metadata.component.properties | Where-Object { $_.name -eq 'qh:hw:memory-bytes' }).value
        if ("$m" -eq "$($cs.TotalPhysicalMemory)") { Ok "hardware inventory: memory as reported by CIM ($m bytes)" } else { Ko 'hardware inventory' "memory $m, expected $($cs.TotalPhysicalMemory)" }
        $hw.metadata.properties | Where-Object { $_.name -eq 'qh:warning' } | ForEach-Object { Write-Host "      warning: $($_.value)" -ForegroundColor Yellow }
    }

    Write-Host '== life of the service' -ForegroundColor Cyan
    $old = (Get-CimInstance Win32_Service -Filter "Name='qhagent'").ProcessId
    Stop-Process -Id $old -Force
    if (WaitFor 60 { $x = Get-CimInstance Win32_Service -Filter "Name='qhagent'"; $x.State -eq 'Running' -and $x.ProcessId -ne $old -and $x.ProcessId -ne 0 }) { Ok 'killed: started again by the service manager' } else { Ko 'recovery' (State) }
    $o = Run $A -c $cfg service stop
    if ($code -eq 0 -and (State) -eq 'Stopped') { Ok 'stopped' } else { Ko 'stop' $o }
    $o = Run icacls "$P\plugins\qh-plugin-hello.exe" /grant '*S-1-5-32-545:M'
    $o = Run $A -c $cfg service start
    Start-Sleep 2
    $l = Get-Content $log -Raw   # the service keeps the file open: Get-Content allows it
    if ($l -match "plugin 'hello' not loaded: .*writable by S-1-5-32-545") { Ok 'plugin that users can change: not loaded' } else { Ko 'insecure plugin' 'no refusal in the log' }
    $o = Run $A -c $cfg audit-verify
    if ($o -match 'audit chain OK') { Ok 'audit chain intact across the restarts' } else { Ko 'audit chain' $o }

    Write-Host '== removal' -ForegroundColor Cyan
    $o = Run $A -c $cfg service uninstall
    if ($code -eq 0 -and (WaitFor 10 { -not (Get-Service qhagent -ErrorAction SilentlyContinue) })) { Ok 'service removed' } else { Ko 'uninstall' $o }
    if ((Test-Path $cfg) -and -not (Get-Process qhagent -ErrorAction SilentlyContinue)) { Ok 'no process left, configuration kept' } else { Ko 'after the removal' 'process still running or configuration lost' }
} finally {
    if ($script:fail -and (Test-Path "$D\logs\qhagent.log")) { Write-Host '--- service log (last 40 lines)'; Get-Content "$D\logs\qhagent.log" -Tail 40 | ForEach-Object { Write-Host $_.Substring(0, [Math]::Min(400, $_.Length)) } }
    if (Get-Service qhagent -ErrorAction SilentlyContinue) { Run "$P\qhagent.exe" -c "$D\agent.toml" service uninstall | Out-Null }
    if (-not $Keep) { foreach ($x in $P, $D, $Bad, $K) { if (Test-Path $x) { Remove-Item -Recurse -Force $x -ErrorAction SilentlyContinue } } }
}
Write-Host ''
Write-Host "RESULT: $($script:pass) passed, $($script:fail) failed"
exit [int]($script:fail -gt 0)
