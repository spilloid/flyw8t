<#
.SYNOPSIS
Checks the built MSVC helper without launching its consent UI.
.DESCRIPTION
Uses the MSVC toolchain's dumpbin to reject VC redistributable imports and
require System32-only dependent DLL loading. Run on the native-window-media
build in Windows CI and again on the signed rehearsal executable.
#>
param([Parameter(Mandatory)][string]$Binary)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = (Resolve-Path -LiteralPath $Binary).Path

$command = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if ($command) {
    $dumpbin = $command.Source
} else {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'MSVC dumpbin is required to check the helper runtime imports.'
    }
    $candidates = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe')
    if ($LASTEXITCODE -ne 0 -or $candidates.Count -eq 0) {
        throw 'The MSVC toolchain did not provide dumpbin.'
    }
    $dumpbin = $candidates[0]
}

$dependencies = & $dumpbin /nologo /dependents $path
if ($LASTEXITCODE -ne 0) { throw 'dumpbin could not inspect the helper imports.' }
$imports = @($dependencies | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z0-9_.-]+\.dll)\s*$') { $Matches[1] }
})
if ($imports.Count -eq 0) { throw 'No DLL imports were found; the helper runtime check is incomplete.' }
$redistributable = @($imports | Where-Object {
    $_ -match '^(?:(?:vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp)[0-9][^.]*|ucrtbased)\.dll$'
})
if ($redistributable.Count -gt 0) {
    throw "The helper requires a VC redistributable DLL: $($redistributable -join ', ')."
}

$configuration = & $dumpbin /nologo /loadconfig $path
if ($LASTEXITCODE -ne 0) { throw 'dumpbin could not inspect the helper load configuration.' }
$loadFlags = @($configuration | ForEach-Object {
    if ($_ -match '^\s*(?:0x)?([0-9a-f]+)\s+Dependent\s*Load\s*Flags\s*$') {
        [Convert]::ToUInt32($Matches[1], 16)
    }
})
if ($loadFlags.Count -ne 1 -or $loadFlags[0] -ne 0x800) {
    throw 'The helper must set DependentLoadFlags to 0x800 (System32 only).'
}
Write-Host "Helper runtime imports verified: $($imports -join ', ')."
Write-Host 'DependentLoadFlags: 0x800 (System32 only).'
