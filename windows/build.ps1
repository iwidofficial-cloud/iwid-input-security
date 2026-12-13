# Compile the portable .NET Framework GUI and run only its non-interactive checks.
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$runtime = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$dotnet = (Get-Command dotnet.exe -CommandType Application).Source
$sdk = (& $dotnet --version).Trim()
$csc = Join-Path (Split-Path $dotnet) "sdk\$sdk\Roslyn\bincore\csc.dll"
if (!(Test-Path -LiteralPath $csc)) { throw 'Install a .NET SDK to build this file.' }
$root = Split-Path $PSScriptRoot
$dest = Join-Path $root 'packages'
New-Item -ItemType Directory -Path $dest -Force | Out-Null
$exe = Join-Path $dest 'IWID-KeyGuard-Windows-0.2.0.exe'
$argsForBuild = @(
    '/nologo', '/noconfig', '/nostdlib+', '/deterministic+', '/optimize+', '/debug-',
    '/target:winexe', '/platform:anycpu', '/warnaserror+', '/utf8output', '/codepage:65001',
    "/pathmap:$root=.", "/out:$exe", "/win32manifest:$PSScriptRoot\app.manifest"
)
foreach ($dll in @('mscorlib','System','System.Core','System.Windows.Forms','System.Drawing')) {
    $argsForBuild += "/reference:$runtime\$dll.dll"
}
& $dotnet $csc @argsForBuild "$PSScriptRoot\KeyGuard.cs"
if ($LASTEXITCODE) { throw 'Compilation failed.' }
$test = Start-Process -FilePath $exe -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
if ($test.ExitCode -ne 0) { throw "Self-test failed with exit code $($test.ExitCode)." }
Write-Output 'Windows keyboard notification registration and state transitions passed.'
(Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
