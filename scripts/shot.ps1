Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$sh = New-Object -ComObject WScript.Shell
function Shot($n) {
  Start-Sleep 2
  $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
  $i = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen(0,0,0,0,$i.Size)
  $h = [Diagnostics.Process]::GetProcesses() | Where-Object { $_.MainWindowTitle } | ForEach-Object { "$($_.ProcessName): $($_.MainWindowTitle)" }
  Write-Host "[$n] $($b.Width)x$($b.Height) $($h -join ' | ')"
  $cw=[Math]::Min(760,$b.Width); $ch=[Math]::Min(600,$b.Height); $x=[int](($b.Width-$cw)/2); $y=[int](($b.Height-$ch)/2)
  $c = $i.Clone((New-Object Drawing.Rectangle $x,$y,$cw,$ch), 'Format24bppRgb')
  $m = New-Object IO.MemoryStream; $c.Save($m, [Drawing.Imaging.ImageFormat]::Png)
  $t = [Convert]::ToBase64String($m.ToArray()); for ($k=0; $k -lt $t.Length; $k+=4000) { Write-Host "IMG $n $($t.Substring($k,[Math]::Min(4000,$t.Length-$k)))" }
}
$w = "$env:TEMP\shots"; mkdir $w -Force | Out-Null
$cert = New-SelfSignedCertificate -Subject 'CN=t' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm ECDSA_nistP256 -CurveExport CurveName
[IO.File]::WriteAllText("$w\ca.pem", "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n")
[IO.File]::WriteAllText("$w\t.txt", 'qhe_test0123456789abcdef')
$code = & out\qhctl.exe activation-code --url https://qh.example.invalid --agent pc07.sede1 --token-file "$w\t.txt" --ca "$w\ca.pem" --plugin-key out\plugins.pub
$p = Start-Process (Resolve-Path out\qhagent-setup-0.1.0.exe) -ArgumentList '/LANG=it' -PassThru
Start-Sleep 6; $sh.AppActivate('Installazione') | Out-Null; Shot 1
[Windows.Forms.Clipboard]::SetText($code.Substring(0,300)); $sh.SendKeys('^v'); Start-Sleep 1; Shot 2
$sh.SendKeys('%a'); Shot 3; $sh.SendKeys('{ENTER}'); Start-Sleep 1
[Windows.Forms.Clipboard]::SetText($code); $sh.SendKeys('^a'); $sh.SendKeys('^v'); Start-Sleep 1; $sh.SendKeys('%a'); Shot 4
$sh.SendKeys('{ENTER}'); Shot 5
$sh.SendKeys('{ENTER}'); Start-Sleep 58; Shot 6
$sh.SendKeys('{ENTER}'); Start-Sleep 3
Start-Process "$env:ProgramFiles\qhagent\qhagent.exe" -ArgumentList 'status','--window','--lang','it' -WindowStyle Minimized; Start-Sleep 2; Shot 7
Get-Process qhagent -ErrorAction SilentlyContinue | Where-Object MainWindowTitle | Stop-Process
Start-Process (Resolve-Path out\qhagent-setup-0.1.0.exe) -ArgumentList '/LANG=it'; Start-Sleep 6; Shot 8
