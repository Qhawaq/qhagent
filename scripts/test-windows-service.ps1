# test-windows-service.ps1 - the qhagent Windows service, from installation to removal.
# Run from an ELEVATED prompt in the project root, after: cargo build --release --workspace
#   powershell -ExecutionPolicy Bypass -File .\scripts\test-windows-service.ps1 [-Bin DIR]
# It refuses to run if the qhagent service already exists: a real installation is never touched.
# It ends with pkg jobs run as SYSTEM without a console, like the service does: a test program made
# here is installed in the test directory, and 7-Zip is downloaded (not installed) from GitHub.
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
$Task = 'qhagent-test-pkg'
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
foreach ($e in @('qhagent', 'qhctl', 'qh-plugin-pkg') + ($plugins | ForEach-Object { "qh-plugin-$_" })) {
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

    Write-Host '== pkg jobs as SYSTEM, without a console' -ForegroundColor Cyan
    $q = "$P\pkg"; $repo = "$q\repo"; $prog = "$P\app\qhtest.exe"; $pexe = "$P\plugins\qh-plugin-pkg.exe"
    New-Item -ItemType Directory -Force $repo | Out-Null
    Copy-Item "$B\qh-plugin-pkg.exe" "$P\plugins"
    Run "$B\qhctl.exe" keygen "$K\jobs" | Out-Null
    Run "$B\qhctl.exe" sign-plugin --key "$K\plugins.key" --manifest "$Root\plugins\qh-plugin-pkg\packaging\pkg.manifest.template.json" --binary "windows=$pexe" --dir "$P\plugins" | Out-Null
    # an EXE installer: /S /D=PATH (last, no quotes, spaces allowed: as NSIS) copies itself there, /noop answers 0 and installs nothing
    [IO.File]::WriteAllText("$q\setup.cs", @"
using System; using System.IO; using System.Reflection;
[assembly: AssemblyFileVersion("2.5.1")]
class Setup { static int Main(string[] a) {
  if (Array.IndexOf(a, "/noop") >= 0) return 0;
  if (Array.IndexOf(a, "/S") < 0) return 2;
  string c = Environment.CommandLine; int i = c.IndexOf("/D="); if (i < 0) return 3;
  string d = c.Substring(i + 3).Trim(); Directory.CreateDirectory(Path.GetDirectoryName(d));
  File.Copy(Assembly.GetExecutingAssembly().Location, d, true); return 0; } }
"@)
    $o = Run "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\csc.exe" /nologo "/out:$repo\qhsetup.exe" "$q\setup.cs"
    if ($code -ne 0) { Ko 'test installer' $o }
    $sha = (Get-FileHash "$repo\qhsetup.exe" -Algorithm SHA256).Hash.ToLower()
    $gh = 'https://github.com/ip7z/7zip/releases/download/'
    [IO.File]::WriteAllText("$q\pkg-policy.toml", "[internal]`nwin_sources = ['$repo\', '$gh']`n")
    [IO.File]::WriteAllText("$q\agent.toml", "agent_id = ""test01.site1""`nstate_dir = '$D\state-pkg'`nplugin_dir = '$P\plugins'`nallow_mutating = true`n" +
        "[trust]`nplugin_keys = [""$((Get-Content "$K\plugins.pub" -Raw).Trim())""]`njob_keys = [""$((Get-Content "$K\jobs.pub" -Raw).Trim())""]`n" +
        "[plugins]`nenabled = [""pkg""]`nallowed_capabilities = [""fs.read"", ""fs.write"", ""proc.exec"", ""registry.read"", ""net.outbound"", ""pkg.install"", ""pkg.remove"", ""system.reboot""]`n")
    $script:jn = 0
    function SystemJob($params) {
        $script:jn++; $f = "$q\job$($script:jn).json"; $out = "$q\out$($script:jn).json"
        [IO.File]::WriteAllText("$f.params", ($params | ConvertTo-Json -Compress -Depth 10))
        Run "$B\qhctl.exe" sign-job --key "$K\jobs.key" --agent test01.site1 --plugin pkg --action install --params "@$f.params" --ttl 1h --out $f | Out-Null
        $act = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c `"`"$A`" -c `"$q\agent.toml`" apply-job `"$f`" > `"$out`" 2> `"$out.err`" & echo done > `"$out.done`"`""
        Register-ScheduledTask -TaskName $Task -Action $act -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest) -Force | Out-Null
        Start-ScheduledTask -TaskName $Task
        if (-not (WaitFor 180 { Test-Path "$out.done" })) { Write-Host '      no answer in 180 s' }
        try { $r = [IO.File]::ReadAllText($out) | ConvertFrom-Json } catch { $r = $null }
        if (-not $r) { Write-Host "      $(Get-Content "$out.err" -Raw -ErrorAction SilentlyContinue)" }
        return $r
    }
    function Show($r) { "$($r.status) $($r.error) $($r.output.outcome) $(@($r.output.violations | ForEach-Object { "$($_.rule): $($_.detail)" }) -join '; ') $(@($r.logs | ForEach-Object { $_.message }) -join ' | ')" }
    function Setup($a) { [ordered]@{ name = 'qhtest'; version = '2.5.1'; installer = [ordered]@{ path = "$repo\qhsetup.exe"; sha256 = $sha; kind = 'exe'; args = @($a) }; detect = [ordered]@{ type = 'file'; path = $prog } } }
    function Zip($url) { [ordered]@{ packages = @([ordered]@{ name = '7zip'; version = '26.06'; installer = [ordered]@{ url = $url; sha256 = '9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec'; kind = 'exe'; args = @('/S') }; detect = [ordered]@{ type = 'file'; path = "$P\no\7z.exe" } }); dry_run = $true } }

    $r = SystemJob ([ordered]@{ packages = @(Setup @('/S', "/D=$prog")); dry_run = $true })
    if ($r.status -eq 'ok' -and $r.output.outcome -eq 'planned' -and $r.output.plan[0].op -eq 'install' -and -not (Test-Path $prog)) { Ok 'dry run of an EXE installer: planned, nothing installed' } else { Ko 'dry run' (Show $r) }
    $r = SystemJob ([ordered]@{ packages = @(Setup @('/noop')) })
    if ($r.status -eq 'failed' -and $r.output.outcome -eq 'failed' -and $r.error -like '*found not installed*') { Ok 'installer that answers 0 and installs nothing: job failed, report kept' } else { Ko 'false success' (Show $r) }
    $r = SystemJob ([ordered]@{ packages = @(Setup @('/S', "/D=$prog")) })
    if ($r.status -eq 'ok' -and $r.output.outcome -eq 'ok' -and $r.output.items[0].after -eq '2.5.1.0' -and (Test-Path $prog)) { Ok 'EXE installed, version read from the file' } else { Ko 'install' (Show $r) }
    $r = SystemJob ([ordered]@{ packages = @(Setup @('/S', "/D=$prog")) })
    if ($r.status -eq 'ok' -and $r.output.outcome -eq 'nothing-to-do') { Ok 'install again: nothing to do' } else { Ko 'install again' (Show $r) }
    $r = SystemJob (Zip "${gh}26.06/7z2606-x64.exe")
    if ($r.status -eq 'ok' -and $r.output.outcome -eq 'planned') { Ok "https download with redirect, SHA-256 verified ($($r.output.duration_ms) ms)" } else { Ko 'https download' (Show $r) }
    $r = SystemJob (Zip "${gh}26.06/no-such-file.exe")
    if ($r.output.outcome -eq 'rejected' -and "$($r.output.violations[0].detail)" -like '*HTTP 404*') { Ok 'https download of a missing file: refused with the reason' } else { Ko 'https 404' (Show $r) }
    Remove-Item $pexe -Force
    $r = SystemJob ([ordered]@{ packages = @(Setup @('/S', "/D=$prog")) })
    if ($r.status -eq 'rejected' -and $r.error -like '*qh-plugin-pkg.exe*antivirus*') { Ok 'program of the plugin missing: refused, naming file and antivirus' } else { Ko 'missing plugin' (Show $r) }
} finally {
    if ($script:fail -and (Test-Path "$D\logs\qhagent.log")) { Write-Host '--- service log (last 40 lines)'; Get-Content "$D\logs\qhagent.log" -Tail 40 | ForEach-Object { Write-Host $_.Substring(0, [Math]::Min(400, $_.Length)) } }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-Service qhagent -ErrorAction SilentlyContinue) { Run "$P\qhagent.exe" -c "$D\agent.toml" service uninstall | Out-Null }
    if (-not $Keep) { foreach ($x in $P, $D, $Bad, $K) { if (Test-Path $x) { Remove-Item -Recurse -Force $x -ErrorAction SilentlyContinue } } }
}
Write-Host ''
Write-Host "RESULT: $($script:pass) passed, $($script:fail) failed"
exit [int]($script:fail -gt 0)
