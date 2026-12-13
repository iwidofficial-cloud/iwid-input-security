# Compile the portable .NET Framework GUI and run only its non-interactive checks.
param([switch]$Interop)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$runtime = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$dotnet = (Get-Command dotnet.exe -CommandType Application).Source
$sdk = (& $dotnet --version).Trim()
$csc = Join-Path (Split-Path $dotnet) "sdk\$sdk\Roslyn\bincore\csc.dll"
if (!(Test-Path -LiteralPath $csc)) { throw 'Install a .NET SDK to build this file.' }
$root = Split-Path $PSScriptRoot
$dest = Join-Path $root 'packages/windows'
New-Item -ItemType Directory -Path $dest -Force | Out-Null
$exe = Join-Path $dest 'IWID-Input-Security.exe'
$dep = Join-Path $root 'build/pinned/qrcoder.1.9.0.nupkg'
if (!(Test-Path -LiteralPath $dep)) {
    New-Item -ItemType Directory -Path (Split-Path $dep) -Force | Out-Null
    Invoke-WebRequest -Uri 'https://api.nuget.org/v3-flatcontainer/qrcoder/1.9.0/qrcoder.1.9.0.nupkg' -OutFile $dep
}
if ((Get-FileHash -LiteralPath $dep -Algorithm SHA256).Hash -ne '555F647CF2CC5EE79D1AE9823EA559CB51E7AF6B8F2AA5FAF66CB15F55FD59E4') {
    throw 'QRCoder hash mismatch'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($dep)
try {
    foreach ($file in @(@('lib/net40/QRCoder.dll','QRCoder.dll'),@('LICENSE.txt','QRCoder-LICENSE.txt'))) {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($file[0]),(Join-Path $dest $file[1]),$true)
    }
} finally { $zip.Dispose() }
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination (Join-Path $dest 'IWID-LICENSE.txt') -Force
$argsForBuild = @(
    '/nologo', '/noconfig', '/nostdlib+', '/deterministic+', '/optimize+', '/debug-',
    '/target:winexe', '/platform:anycpu', '/warnaserror+', '/utf8output', '/codepage:65001',
    "/pathmap:$root=.", "/out:$exe", "/win32manifest:$PSScriptRoot\app.manifest"
)
foreach ($dll in @('mscorlib','System','System.Core','System.Windows.Forms','System.Drawing','System.Security')) {
    $argsForBuild += "/reference:$runtime\$dll.dll"
}
$argsForBuild += "/reference:$dest\QRCoder.dll"
if ($Interop) {
    $testDir = Join-Path $root 'build/interop'
    New-Item -ItemType Directory -Force -Path $testDir | Out-Null
    Copy-Item -LiteralPath "$dest\QRCoder.dll" -Destination $testDir -Force
    & $dotnet $csc @argsForBuild '/target:exe' "/out:$testDir\QrRoundTrip.exe" "$PSScriptRoot\Phone.cs" "$PSScriptRoot\tests\QrRoundTrip.cs"
    if ($LASTEXITCODE) { throw 'Interoperability test compilation failed.' }
}
if ($Interop) {
    & $dotnet $csc @argsForBuild "/out:$testDir\Fixture.exe" "$PSScriptRoot\tests\Fixture.cs"
    if ($LASTEXITCODE) { throw 'Fixture build failed.' }
    & $dotnet $csc @argsForBuild '/target:exe' "/out:$testDir\FileGuardTest.exe" "$PSScriptRoot\Phone.cs" "$PSScriptRoot\Protection.cs" "$PSScriptRoot\FileGuard.cs" "$PSScriptRoot\tests\FileGuardTest.cs"
    if ($LASTEXITCODE) { throw 'File control test build failed.' }
    & "$testDir\FileGuardTest.exe"
    if ($LASTEXITCODE) { throw "File control verification failed with exit code $LASTEXITCODE." }
}
foreach ($file in @('InputSecurity','Protection','FileGuard','Phone','Dashboard','MobileTests')) {
    $argsForBuild += "$PSScriptRoot\$file.cs"
}
& $dotnet $csc @argsForBuild
if ($LASTEXITCODE) { throw 'Compilation failed.' }
$test = Start-Process -FilePath $exe -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
if ($test.ExitCode -ne 0) { throw "Self-test failed with exit code $($test.ExitCode)." }
Write-Output 'Notifications, session gates, QR rendering, HMAC, TOTP, DPAPI and replay checks passed.'
(Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
