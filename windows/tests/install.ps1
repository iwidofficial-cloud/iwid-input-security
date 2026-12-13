# Only run on fresh disposable GitHub-hosted Windows runners.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Use a disposable GitHub-hosted runner for MSI install tests.'
}
$msi = (Resolve-Path 'packages/IWID-Input-Security-Windows-1.4.1.msi').Path
$target = Join-Path $env:LOCALAPPDATA 'Programs\IWID Input Security'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'IWID Input Security.lnk'
if ((Test-Path -LiteralPath $target) -or (Test-Path -LiteralPath $link)) { throw 'Existing installation' }
function Invoke-IwidInstallerTest([string]$Action, [string]$Package = $msi) {
    $log = Join-Path $env:RUNNER_TEMP 'iwid-install-test.log'
    $cli = @($Action, ('"' + $Package + '"'), '/qn', '/norestart', '/L*v', ('"' + $log + '"'))
    $run = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $cli -WindowStyle Hidden -Wait -PassThru
    if ($run.ExitCode -ne 0) {
        Select-String -Path $log -Pattern 'Error [0-9]{4}|Return value 3' |
            ForEach-Object { $_.Matches.Value } | Select-Object -First 10
        throw "MSI test failed with exit code $($run.ExitCode)"
    }
}

$oldProgram = Join-Path $env:LOCALAPPDATA 'Programs\IWID KeyGuard\IWID-KeyGuard.exe'
$oldLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'IWID KeyGuard.lnk'
if ((Test-Path -LiteralPath $oldProgram) -or (Test-Path -LiteralPath $oldLink)) { throw 'Existing previous version' }

function Test-IwidInstallation {
    Invoke-IwidInstallerTest '/i'
    try {
        foreach ($item in @('IWID-Input-Security.exe','QRCoder.dll','IWID-LICENSE.txt','QRCoder-LICENSE.txt')) {
            if ((Get-FileHash "$target\$item").Hash -ne (Get-FileHash "packages\windows\$item").Hash) {
                throw "Installed file mismatch for $item"
            }
        }
        if (!(Test-Path -LiteralPath $link)) { throw 'Missing Start menu link' }
        $version = (Get-Item -LiteralPath "$target\IWID-Input-Security.exe").VersionInfo
        if ($version.ProductName -ne 'IWID Input Security' -or $version.FileVersion -ne '1.4.1.0') {
            throw 'Unexpected product metadata'
        }
        $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
        if ($shortcut.TargetPath -ne "$target\IWID-Input-Security.exe") { throw 'Shortcut target mismatch' }
        if ((Test-Path -LiteralPath $oldProgram) -or (Test-Path -LiteralPath $oldLink)) {
            throw 'Previous program or shortcut is still installed'
        }
        $selfTest = Start-Process -FilePath "$target\IWID-Input-Security.exe" -ArgumentList '--self-test' -WindowStyle Hidden -Wait -PassThru
        if ($selfTest.ExitCode -ne 0) { throw "Installed checks failed with exit code $($selfTest.ExitCode)" }
    } finally {
        Invoke-IwidInstallerTest '/x'
    }
    if ((Test-Path -LiteralPath "$target\IWID-Input-Security.exe") -or (Test-Path -LiteralPath $link)) { throw 'Incomplete uninstall' }
}

Test-IwidInstallation
Write-Output 'Clean install, metadata, payload, shortcut, self-test and uninstall passed.'

# Exercise the major upgrade with the exact published predecessor on this disposable runner.
$previous = Join-Path $env:RUNNER_TEMP 'previous.msi'
$source = 'https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.0/IWID-KeyGuard-Windows-1.4.0.msi'
Invoke-WebRequest -Uri $source -OutFile $previous -MaximumRetryCount 2 -TimeoutSec 45
if ((Get-FileHash -LiteralPath $previous -Algorithm SHA256).Hash -ne 'AA42843D1F4725AB99E3C7982D6AC904726A2A8B8CE48D76F29AADFE35135942') {
    throw 'Unexpected v1.4.0 installer'
}
Invoke-IwidInstallerTest '/i' $previous
if (!(Test-Path -LiteralPath $oldProgram) -or !(Test-Path -LiteralPath $oldLink)) {
    throw 'Could not establish v1.4.0 baseline'
}
Test-IwidInstallation
Write-Output 'Upgrade from v1.4.0, removal of previous files and shortcut, and uninstall passed.'
