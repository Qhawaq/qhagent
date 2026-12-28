# test-setup.ps1 - unattended installation, update, new registration and removal with the setup.
# Run from an ELEVATED prompt:
#   powershell -ExecutionPolicy Bypass -File .\scripts\test-setup.ps1 -Setup qhagent-setup-X.exe -Qhctl qhctl.exe -PluginKey plugins.pub
# No server is needed: the address in the test code does not exist, so the agent stays "connecting".
# It refuses to run if qhagent is already installed.
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Qhctl, [Parameter(Mandatory)][string]$PluginKey)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandArgumentPassing = 'Legacy' }
$Setup = (Resolve-Path $Setup).Path; $Qhctl = (Resolve-Path $Qhctl).Path; $PluginKey = (Resolve-Path $PluginKey).Path
$App  = Join-Path $env:ProgramFiles 'qhagent'
$Data = Join-Path $env:ProgramData 'qhagent'
$W    = Join-Path $env:TEMP 'qh-setup-test'
$script:pass = 0; $script:fail = 0
function Ok($m)     { $script:pass++; Write-Host "  PASS $m" -ForegroundColor Green }
function Ko($m, $w) { $script:fail++; Write-Host "  FAIL $m ($w)" -ForegroundColor Red }
function Setup([string]$name, [string[]]$more) {
    $script:setupLog = "$W\$name.log"
    $p = Start-Process $Setup -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=""$setupLog""") + $more) -Wait -PassThru
    return $p.ExitCode
}
# the log of the agent goes to stderr: with 'Stop' PowerShell 5.1 would take it for a failure
function Agent { $ErrorActionPreference = 'Continue'; & "$App\qhagent.exe" @args 2>$null | Out-String }
function State { (Get-CimInstance Win32_Service -Filter "Name='qhagent'").State }
function Status { Agent status --json | ConvertFrom-Json }
function WaitFor([int]$secs, [scriptblock]$cond) {
    $t = [Diagnostics.Stopwatch]::StartNew()
    while ($t.Elapsed.TotalSeconds -lt $secs) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}
function New-Code([string]$agent, [string]$file) {
    [IO.File]::WriteAllText("$W\token.txt", 'qhe_test' + [guid]::NewGuid().ToString('N'))
    $c = & $Qhctl activation-code --url https://qh-setup-test.invalid --agent $agent --token-file "$W\token.txt" --ca "$W\ca.pem" --plugin-key $PluginKey
    if ($LASTEXITCODE -ne 0) { throw 'activation-code failed' }
    [IO.File]::WriteAllText($file, "$c")
}

$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an administrator prompt' }
if ((Get-Service qhagent -ErrorAction SilentlyContinue) -or (Test-Path $App) -or (Test-Path "$Data\agent.toml")) { throw 'qhagent is already installed on this computer: test not run' }
if (Test-Path $W) { Remove-Item -Recurse -Force $W }
New-Item -ItemType Directory $W | Out-Null
$cert = New-SelfSignedCertificate -Subject 'CN=qhagent setup test' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm ECDSA_nistP256 -CurveExport CurveName
[IO.File]::WriteAllText("$W\ca.pem", "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n")
Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)"

try {
    Write-Host '== refusals' -ForegroundColor Cyan
    New-Code 'test01.site1' "$W\code1.txt"
    $c = Setup 'nocode' @()
    if ($c -ne 0 -and -not (Test-Path $App)) { Ok "new computer without a code: nothing installed (exit code $c)" } else { Ko 'no code' "exit code $c" }
    $all = [IO.File]::ReadAllText("$W\code1.txt"); [IO.File]::WriteAllText("$W\cut.txt", $all.Substring(0, 200))
    $c = Setup 'cut' @("/CODEFILE=""$W\cut.txt""")
    if ($c -ne 0 -and -not (Test-Path $App)) { Ok "code copied in part: nothing installed (exit code $c)" } else { Ko 'partial code' "exit code $c" }

    Write-Host '== installation' -ForegroundColor Cyan
    $c = Setup 'install' @("/CODEFILE=""$W\code1.txt""")
    if ($c -eq 0 -and (State) -eq 'Running') { Ok 'installed, service running' } else { Ko 'install' "exit code $c, service $(State)" }
    if ((Test-Path "$W\code1.txt") -and -not (Get-Content $setupLog -Raw).Contains($all.Substring(0, 60))) { Ok 'the code is not in the setup log' } else { Ko 'code in the log' '-' }
    $log = "$Data\logs\qhagent.log"
    $n = @(Select-String -Path $log -Pattern 'plugin.loaded').Count
    if (WaitFor 30 { (Status).state -eq 'connecting' }) { Ok 'status: server not reachable yet, as expected' } else { Ko 'status' ((Status).state) }
    $s = Status
    if ($s.agent_id -eq 'test01.site1' -and $s.server -eq 'qh-setup-test.invalid') { Ok 'registered with the name and server of the code' } else { Ko 'identity' "$($s.agent_id) $($s.server)" }
    $text = Agent status --lang it
    if ($text -match 'Server non ancora raggiungibile') { Ok 'status in Italian' } else { Ko 'status in Italian' $text }
    $users = 'S-1-5-32-545'
    $sid = { param($p) @((Get-Acl -LiteralPath $p).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }) }
    if ((& $sid "$Data\public\status.json") -contains $users) { Ok 'users can read the status' } else { Ko 'status ACL' ((& $sid "$Data\public\status.json") -join ' ') }
    $open = @('agent.toml', 'agent.key', 'enroll.token' | Where-Object { @(& $sid "$Data\$_" | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_ }).Count })
    if ($open.Count -eq 0) { Ok 'configuration, key and token: SYSTEM and Administrators only' } else { Ko 'open files' ($open -join ', ') }
    $out = Agent plugins
    $missing = @('inventory-software', 'inventory-hardware', 'patch-os' | Where-Object { $out -notmatch "(?m)^$_ " })
    if ($missing.Count -eq 0) { Ok 'plugins of the setup accepted (signature and permissions)' } else { Ko 'plugins' "$($missing -join ', '): $out" }
    # that command loads the agent from an administrator's account: it must not leave it in the lists
    $mine = @('.', 'agent.toml', 'state', 'state\audit.jsonl' | Where-Object { (& $sid "$Data\$_") -contains $id.Identity.User.Value })
    if ($mine.Count -eq 0) { Ok 'commands of an administrator leave no access to his account' } else { Ko 'account in the lists' ($mine -join ', ') }
    # product name and version: the same everywhere, as code signing requires
    $want = (Get-Item $Setup).VersionInfo.ProductVersion.Trim()
    $bad = @(@($Setup) + @(Get-ChildItem $App -Recurse -Filter *.exe | Where-Object Name -notlike 'unins*' | ForEach-Object FullName) + $Qhctl | Where-Object {
        $v = (Get-Item $_).VersionInfo; "$($v.ProductName)".Trim() -ne 'qhagent' -or "$($v.ProductVersion)".Trim() -ne $want })
    if ($want -and $bad.Count -eq 0) { Ok "every program says qhagent $want" } else { Ko "version information (setup: $want)" ($bad -join ', ') }
    $lnk = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter '*qhagent*.lnk')
    if ($lnk.Count -eq 1) { Ok "Start menu: $($lnk[0].BaseName)" } else { Ko 'Start menu' "$($lnk.Count) entries" }

    Write-Host '== update and new registration' -ForegroundColor Cyan
    $k1 = (Get-FileHash "$Data\agent.key").Hash
    # what versions before 0.1.2 left behind
    foreach ($f in 'agent.toml', 'agent.key', 'state') { & icacls "$Data\$f" /grant "*$($id.Identity.User.Value):F" | Out-Null }
    $c = Setup 'update' @()
    if ($c -eq 0 -and (State) -eq 'Running' -and (Get-FileHash "$Data\agent.key").Hash -eq $k1) { Ok 'update without a code: running, same key' } else { Ko 'update' "exit code $c, service $(State)" }
    $old = { @('agent.toml', 'agent.key', 'state' | Where-Object { (& $sid "$Data\$_") -contains $id.Identity.User.Value }) }
    [void](WaitFor 15 { (& $old).Count -eq 0 })   # the service closes the state directory when it starts
    $mine = @(& $old)
    if ($mine.Count -eq 0) { Ok 'update closes the files that earlier versions left open to the installing account' } else { Ko 'old access kept' ($mine -join ', ') }
    New-Code 'test02.site1' "$W\code2.txt"
    $c = Setup 'again' @("/CODEFILE=""$W\code2.txt""")
    $new = WaitFor 30 { (Status).agent_id -eq 'test02.site1' -and (Test-Path "$Data\agent.key") }
    if ($c -eq 0 -and $new -and (Get-FileHash "$Data\agent.key").Hash -ne $k1) { Ok 'new code: other name, other key' } else { Ko 'new registration' "exit code $c, $((Status).agent_id)" }

    Write-Host '== removal' -ForegroundColor Cyan
    $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -eq 'qhagent' }
    if ($u) { Ok "listed among the programs (version $($u.DisplayVersion))" } else { Ko 'uninstall entry' '-' }
    Start-Process "$App\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
    if (WaitFor 60 { -not (Get-Service qhagent -ErrorAction SilentlyContinue) -and -not (Test-Path $App) }) { Ok 'service and programs removed' } else { Ko 'removal' "$(State) $((Get-ChildItem $App -Recurse -ErrorAction SilentlyContinue).FullName -join ' ')" }
    if (-not (Test-Path $Data)) { Ok 'configuration, key, state and logs removed' } else { Ko 'left behind' ((Get-ChildItem $Data -Recurse).FullName -join ' ') }
} finally {
    if ($script:fail) {
        foreach ($f in @(Get-ChildItem "$W\*.log")) { Write-Host "--- $($f.Name)"; Get-Content $f | Where-Object { $_ -match 'qhagent|rror|efused|xception' } | Select-Object -Last 25 | Write-Host }
        if (Test-Path "$Data\logs\qhagent.log") { Write-Host '--- service log'; Get-Content "$Data\logs\qhagent.log" -Tail 20 | Write-Host }
    }
    if (Test-Path "$App\unins000.exe") { Start-Process "$App\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait }
    Remove-Item -Recurse -Force $W -ErrorAction SilentlyContinue
}
Write-Host ''
Write-Host "RESULT: $($script:pass) passed, $($script:fail) failed"
exit [int]($script:fail -gt 0)
