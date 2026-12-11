<#
Live check of the Windows service with a real Windows Hello (docs/spec.md, steps 62-68).

Run in PowerShell of the owner's own account, not as an administrator, from the folder that
holds blindfold.exe. Windows Hello and UAC windows come up during the run; the script says
before each one what to do. It installs a test service, BlindfoldTestHello, whose vault holds
only a made-up value, and writes everything it sees to blindfold-check.txt next to the
program: send that file back.

  .\windows-live-check.ps1                 steps 62-66, 63, 64
  .\windows-live-check.ps1 -AfterRestart   step 68, after Windows was restarted
  .\windows-live-check.ps1 -Uninstall      removes the test service (asks UAC)
#>
param([switch]$AfterRestart, [switch]$Uninstall)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$name = 'BlindfoldTestHello'
$bf = Join-Path $PSScriptRoot 'blindfold.exe'
$log = Join-Path $PSScriptRoot 'blindfold-check.txt'
$env:BLINDFOLD_SERVICE = $name
Remove-Item Env:BLINDFOLD_KEY_FILE, Env:BLINDFOLD_OWNER_SIGNING_KEY -ErrorAction SilentlyContinue
$results = [ordered]@{}

function Say($text) { $line = "$(Get-Date -Format 'HH:mm:ss') $text"; Write-Host $line; Add-Content -Path $log -Value $line }
function Mark($step, $ok, $detail) {
    $results[$step] = if ($ok) { 'PASS' } else { 'FAIL' }
    Say "[$($results[$step])] $step $detail"
}
function Run-Bf { $out = & $bf @args 2>&1 | Out-String; Say "> blindfold $($args -join ' ')`n$($out.Trim())`n  exit $LASTEXITCODE"; return @{ text = $out; code = $LASTEXITCODE } }
function Mcp([string]$text) {
    $call = @{ jsonrpc = '2.0'; id = 2; method = 'tools/call'; params = @{ name = 'run'; arguments = @{ argv = @('cmd', '/d', '/c', "echo $text %T%"); env = @{ T = 'bf://svc/token' }; reason = "live check: $text" } } } | ConvertTo-Json -Depth 6 -Compress
    $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}'
    $lines = ($init, $call) -join "`n" | & $bf mcp
    $answer = ($lines | Select-Object -Last 1 | ConvertFrom-Json).result.content[0].text
    Say "> run «echo $text %T%»`n$answer"
    return $answer
}

if (-not (Test-Path $bf)) { Write-Host "blindfold.exe is not next to this script"; exit 1 }
Unblock-File $bf -ErrorAction SilentlyContinue
$os = Get-CimInstance Win32_OperatingSystem
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say "=== $($os.Caption) $($os.BuildNumber); account $env:USERNAME; elevated now: $elevated; $(Get-Date -Format s)"

if ($Uninstall) {
    Say 'Removing the test service: confirm the UAC window'
    $p = Start-Process -FilePath $bf -ArgumentList 'service', 'uninstall', '--name', $name -Verb RunAs -Wait -PassThru
    Say "uninstall exit $($p.ExitCode). The vault folder C:\ProgramData\$name stays; it holds only the made-up value"
    exit $p.ExitCode
}

if ($AfterRestart) {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    Say "boot: $($os.LastBootUpTime); service: $($svc.Status), $($svc.StartType)"
    $answer = Mcp 'after-restart'
    Mark '68 after restart, nobody asked' (($svc.Status -eq 'Running') -and ($answer -match '\[bf://svc/token\]') -and ($answer -notmatch 'made-up')) ''
    $results | Format-Table -AutoSize | Out-String | ForEach-Object { Say $_ }
    exit 0
}

if ($elevated) {
    # The built-in Administrator account (as on an Azure machine) is elevated in every window;
    # elsewhere an elevated window is a mistake, and steps 63 and 64 would prove nothing.
    Say 'This window runs with full administrator rights: steps 63 and 64 are skipped, they need an account without them. On a computer with UAC, open PowerShell normally instead.'
}

# Step 62: install. Windows Hello first, then UAC.
Say 'STEP 62. A Windows Hello window comes up: confirm it (PIN, face or finger). Then a UAC window: confirm it.'
$r = Run-Bf service install --name $name
$svc = Get-Service $name -ErrorAction SilentlyContinue
Mark '62 install with Hello and UAC' (($r.code -eq 0) -and ($svc.Status -eq 'Running')) ''
if ($r.code -ne 0) { Say 'The installation did not finish; the rest needs the service. Send blindfold-check.txt back.'; exit 1 }

# A made-up value, set by the owner's command through the service.
$r = 'tok-3307-made-up' | & $bf set svc/token --stdin 2>&1 | Out-String
Say "> blindfold set svc/token --stdin`n$($r.Trim())"

if ($elevated) { $results['63'] = 'SKIP'; $results['64'] = 'SKIP' } else {
# Step 63: the owner's account gets neither the key nor the vault.
$listing = Get-ChildItem "C:\ProgramData\$name" -ErrorAction SilentlyContinue -ErrorVariable denied
$creds = cmdkey /list | Select-String -SimpleMatch -Pattern 'blindfold'
Mark '63 vault folder closed, nothing in Credential Manager' (($null -eq $listing) -and ($denied.Count -gt 0) -and ($null -eq $creds)) "($($denied[0].CategoryInfo.Reason))"

# Step 64: no memory dump of the service from this account.
$pid64 = (Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId
$dump = Join-Path $env:TEMP 'blindfold-service.dmp'
Remove-Item $dump -ErrorAction SilentlyContinue
Start-Process -FilePath rundll32.exe -ArgumentList "C:\Windows\System32\comsvcs.dll, MiniDump $pid64 $dump full" -Wait -WindowStyle Hidden
$dumped = Test-Path $dump
if ($dumped) { Remove-Item $dump -Force }
Mark '64 no memory dump of the service' (-not $dumped) "(process $pid64)"
}

# Step 65: a session's request waits; the owner approves with Windows Hello.
$first = Mcp 'step65'
$queued = $first -match 'queued'
Say 'STEP 65. A Windows Hello window comes up for the approval: confirm it.'
$r = Run-Bf approve --once
$after = Mcp 'step65'
Mark '65 approval signed with Hello, value hidden' ($queued -and ($r.code -eq 0) -and ($after -match '"exit_code": 0') -and ($after -match '\[bf://svc/token\]') -and ($after -notmatch 'made-up')) ''

# Step 66: cancelling the Hello window gives no grant.
$first = Mcp 'step66'
Say 'STEP 66. A Windows Hello window comes up: press Cancel this time.'
$r = Run-Bf approve --once
$pending = Run-Bf pending
Mark '66 cancelled Hello gives no grant' (($first -match 'queued') -and ($r.code -ne 0) -and ($pending.text -match 'step66')) ''
foreach ($id in [regex]::Matches($pending.text, 'p-[0-9a-f]+') | ForEach-Object Value) { Run-Bf deny $id | Out-Null }

Say '=== Summary'
$results | Format-Table -AutoSize | Out-String | ForEach-Object { Say $_ }
Say 'Next: restart Windows, sign in, and run .\windows-live-check.ps1 -AfterRestart (step 68).'
