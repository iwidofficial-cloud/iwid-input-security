# SPDX-License-Identifier: MIT
# Windows PowerShell 5.1. Generates offline policies only. Does not deploy them.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$File,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][string]$OutputFolder
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 with ConfigCI.' }
$inputFile = Get-Item -LiteralPath $File -Force
if ($inputFile.Extension -ine '.exe' -or $inputFile.PSIsContainer -or
    $inputFile.FullName -notmatch '^[A-Za-z]:\\' -or $inputFile.Length -gt 256MB -or
    ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Select a single local EXE, without links.'
}
if (Test-Path -LiteralPath $OutputFolder) { throw 'Choose a new output directory.' }
$root = [Environment]::SystemDirectory
$schemas = Join-Path (Split-Path $root) 'schemas\CodeIntegrity'
$template = Join-Path $schemas 'ExamplePolicies\AllowAll.xml'
if (!(Test-Path -LiteralPath $template)) { throw 'Missing Windows App Control template.' }
Import-Module (Join-Path $root 'WindowsPowerShell\v1.0\Modules\ConfigCI\ConfigCI.psd1') -ErrorAction Stop

function Assert-IwidRuleSet([xml]$Policy, [bool]$Audit) {
    $doc = $Policy.SiPolicy
    $options = @($doc.Rules.Rule | ForEach-Object { $_.Option })
    if ($doc.PolicyID -ne $doc.BasePolicyID -or $doc.PolicyType -ne 'Base Policy' -or
        ($options -contains 'Enabled:Audit Mode') -ne $Audit -or
        $options -notcontains 'Enabled:UMCI') { throw 'Unexpected App Control options.' }
    $allows = @($doc.FileRules.Allow | Where-Object { $_.FileName -eq '*' })
    $denies = @($doc.FileRules.Deny | Where-Object { $_.Hash -match '^[A-Fa-f0-9]{64}$' })
    if ($allows.Count -ne 2 -or $denies.Count -lt 1) { throw 'Unexpected App Control rules.' }
    foreach ($kind in @('131','12')) {
        $mode = @($doc.SigningScenarios.SigningScenario | Where-Object { $_.Value -eq $kind })
        if ($mode.Count -ne 1) { throw 'Missing signing scenario.' }
        $refs = @($mode[0].ProductSigners.FileRulesRef.FileRuleRef | ForEach-Object { $_.RuleID })
        if (!($allows | Where-Object { $refs -contains $_.ID })) { throw 'Missing base allow rule.' }
        if ($kind -eq '12' -and !($denies | Where-Object { $refs -contains $_.ID })) {
            throw 'Missing user-mode deny reference.'
        }
    }
}

$stream = [IO.File]::Open($inputFile.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $ExpectedSha256) {
        throw 'The selected file does not match the reviewed hash.'
    }
    $rules = New-CIPolicyRule -Level Hash -Deny -DriverFilePath $inputFile.FullName
    if (!$rules) { throw 'No image hashes available.' }
    $stream.Position = 0
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $ExpectedSha256) {
        throw 'Input changed.'
    }
} finally { $stream.Dispose() }

$out = (New-Item -ItemType Directory -Path $OutputFolder).FullName
$audit = Join-Path $out 'Audit.xml'
$enforce = Join-Path $out 'Enforce.xml'
# ConfigCI can request a writable handle to each input. Never open the Windows
# template for modification. Only merge a disposable byte-for-byte copy.
$working = Join-Path $out 'BaseTemplate.xml'
[IO.File]::WriteAllBytes($working, [IO.File]::ReadAllBytes($template))
if ((Get-FileHash -LiteralPath $working).Hash -ne (Get-FileHash -LiteralPath $template).Hash) {
    throw 'Template copy mismatch.'
}
Merge-CIPolicy -PolicyPaths @($working) -Rules $rules -OutputFilePath $audit | Out-Null
Set-CIPolicyIdInfo -FilePath $audit -PolicyName 'IWID Input Security reviewed image' -ResetPolicyID | Out-Null
Set-RuleOption -FilePath $audit -Option 3 | Out-Null
Set-CIPolicyVersion -FilePath $audit -Version '1.4.1.0'
[xml]$policy = Get-Content -LiteralPath $audit -Raw -Encoding UTF8
foreach ($rule in $policy.SiPolicy.FileRules.Deny) {
    $rule.SetAttribute('FriendlyName','IWID reviewed image')
}
$policy.Save($audit)
Assert-IwidRuleSet $policy $true
Copy-Item -LiteralPath $audit -Destination $enforce
Set-RuleOption -FilePath $enforce -Option 3 -Delete | Out-Null
Set-CIPolicyVersion -FilePath $enforce -Version '1.4.1.1'
[xml]$second = Get-Content -LiteralPath $enforce -Raw -Encoding UTF8
Assert-IwidRuleSet $second $false
if ($policy.SiPolicy.PolicyID -ne $second.SiPolicy.PolicyID) { throw 'Policy identity mismatch.' }
foreach ($mode in @('Audit','Enforce')) {
    $xml = Join-Path $out "$mode.xml"
    if ((Get-Content -LiteralPath $xml -Raw -Encoding UTF8).IndexOf(
        $inputFile.FullName, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw 'A source path was embedded. Keep the output private.'
    }
    ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath (Join-Path $out "$mode.cip") | Out-Null
}
Write-Output 'Generated audit and enforced policy files for private review. No policy installed.'
