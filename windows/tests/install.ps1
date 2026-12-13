# Only run on fresh disposable GitHub-hosted Windows runners.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Use a disposable GitHub-hosted runner for MSI install tests.'
}
$msi = (Resolve-Path 'packages/IWID-KeyGuard-Windows-1.4.0.msi').Path
$target = Join-Path $env:LOCALAPPDATA 'Programs\IWID KeyGuard'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'IWID KeyGuard.lnk'
if ((Test-Path -LiteralPath $target) -or (Test-Path -LiteralPath $link)) { throw 'Existing installation' }
function Invoke-KeyGuardInstallerTest([string]$Action) {
    $log = Join-Path $env:RUNNER_TEMP 'keyguard-test.log'
    $cli = @($Action, ('"' + $msi + '"'), '/qn', '/norestart', '/L*v', ('"' + $log + '"'))
    $run = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $cli -WindowStyle Hidden -Wait -PassThru
    if ($run.ExitCode -ne 0) {
        Select-String -Path $log -Pattern 'Error [0-9]{4}|Return value 3' |
            ForEach-Object { $_.Matches.Value } | Select-Object -First 10
        throw "MSI test failed with exit code $($run.ExitCode)"
    }
}
Invoke-KeyGuardInstallerTest '/i'
try {
    foreach ($item in @('IWID-KeyGuard.exe','QRCoder.dll','IWID-LICENSE.txt','QRCoder-LICENSE.txt')) {
        if ((Get-FileHash "$target\$item").Hash -ne (Get-FileHash "packages\windows\$item").Hash) {
            throw "Installed file mismatch for $item"
        }
    }
    if (!(Test-Path -LiteralPath $link)) { throw 'Missing Start menu link' }
    $selfTest = Start-Process -FilePath "$target\IWID-KeyGuard.exe" -ArgumentList '--self-test' -WindowStyle Hidden -Wait -PassThru
    if ($selfTest.ExitCode -ne 0) { throw "Installed checks failed with exit code $($selfTest.ExitCode)" }
} finally {
    Invoke-KeyGuardInstallerTest '/x'
}
if ((Test-Path -LiteralPath "$target\IWID-KeyGuard.exe") -or (Test-Path -LiteralPath $link)) { throw 'Incomplete uninstall' }
Write-Output 'MSI install, payload checks, Start menu link, self-test and uninstall passed.'
