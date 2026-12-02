# Run on an extracted and independently attestation-verified candidate.
param(
    [Parameter(Mandatory=$true)][string]$PackageDir,
    [Parameter(Mandatory=$true)][string]$Fixture,
    [switch]$BlockOutbound
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$exe = (Resolve-Path (Join-Path $PackageDir 'hguet.exe')).Path
$fixturePath = (Resolve-Path $Fixture).Path
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$rule = "HGUET-consumer-test-$([guid]::NewGuid())"
$created = $false
New-Item -ItemType Directory -Path $scratch | Out-Null
function Invoke-Hguet([string[]]$Arguments, [int[]]$Expected = @(0)) {
    $stdout = & $exe @Arguments 2>$null
    $nativeExit = $LASTEXITCODE
    if ($Expected -notcontains $nativeExit) {
        throw "Unexpected exit $nativeExit for $($Arguments -join ' ')"
    }
    Write-Host "PASS: $($Arguments[0]) exit=$nativeExit"
    return ($stdout -join "`n")
}
try {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture | Format-List
    if ($BlockOutbound) {
        if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled }).Count -ne 0) {
            throw 'Firewall profile disabled'
        }
        New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Program $exe -Profile Any -Enabled True | Out-Null
        $created = $true
        $active = Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule
        $app = $active | Get-NetFirewallApplicationFilter
        if ($active.Action -ne 'Block' -or $active.Direction -ne 'Outbound' -or
            $active.Enabled -ne 'True' -or $app.Program -ne $exe) {
            throw 'Outbound rule not active for candidate path'
        }
        Write-Output 'PASS: active per-executable outbound firewall rule (not a packet-capture test)'
    }
    Push-Location $scratch
    try {
        Invoke-Hguet -Arguments @('--help') | Out-Null
        $info = Get-Content -Raw (Join-Path (Split-Path -Parent $exe) 'BUILD-INFO.json') | ConvertFrom-Json
        $versionOutput = Invoke-Hguet -Arguments @('--version')
        if ($versionOutput.Trim() -ne "hguet $($info.package_version) (unreleased candidate)") { throw 'CLI/package version mismatch' }
        Write-Output $versionOutput
        Invoke-Hguet -Arguments @('demo','--json') | ConvertFrom-Json | Out-Null
        Invoke-Hguet -Arguments @('lab','payment','--json') | ConvertFrom-Json | Out-Null
        $r = Invoke-Hguet -Arguments @('report',$fixturePath,'--offline','--encoding','base64','--json') | ConvertFrom-Json
        if ($r.signing_authorization -ne 'NOT_AUTHORIZED' -or $r.execution_proven -ne $false) { throw 'Report contract' }
        $d = Invoke-Hguet -Arguments @('diff',$fixturePath,$fixturePath,'--offline','--encoding','base64','--json') | ConvertFrom-Json
        if ($d.signing_authorization -ne 'NOT_AUTHORIZED' -or $d.relation -ne 'IDENTICAL_TRANSACTION_BYTES') { throw 'Diff contract' }
        $html = Invoke-Hguet -Arguments @('report',$fixturePath,'--offline','--encoding','base64','--html')
        if (-not $html.StartsWith('<!doctype html>') -or -not $html.Contains('NOT_AUTHORIZED')) { throw 'HTML contract' }
        Set-Content -Path malformed -Value 'not a Solana transaction'
        Invoke-Hguet -Arguments @('report','malformed','--offline') -Expected @(40) | Out-Null
        Invoke-Hguet -Arguments @('check',$fixturePath,'--mode','local','--network','devnet','--encoding','base64') -Expected @(20,30) | Out-Null
    } finally { Pop-Location }
} finally {
    try {
        if ($created) {
            Remove-NetFirewallRule -Name $rule -ErrorAction Stop
            $remaining = Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object Name -eq $rule
            if ($remaining) { throw 'Temporary firewall rule still active after cleanup' }
            Write-Output 'PASS: temporary outbound rule removed'
        }
    } finally { Remove-Item -Recurse -Force $scratch }
}

# Expected nonzero CLI refusal exits must not leak into the script process exit.
# This point is reachable only after all assertions and cleanup succeeded.
Write-Output 'PASS: native Windows consumer CLI smoke (no Rust or Python required)'
exit 0
