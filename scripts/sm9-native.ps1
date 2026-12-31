# PowerShell entry point retained for local builds. The Node command is also
# used on Linux and macOS, with the same ABI and packaged resource checks.
param(
    [ValidateSet('current', 'linux-x86_64', 'linux-aarch64', 'darwin-x86_64', 'darwin-aarch64', 'windows-x86_64')]
    [string]$Platform = 'current',
    [string]$BuildRoot = '',
    [switch]$Clean,
    [switch]$Stage,
    [switch]$PackageRuntime,
    [switch]$Test
)
$ErrorActionPreference = 'Stop'
$arguments = @((Join-Path $PSScriptRoot 'build-sm9-native.mjs'), '--platform', $Platform)
if ($BuildRoot) { $arguments += @('--build-root', $BuildRoot) }
if ($Clean) { $arguments += '--clean' }
if ($Stage) { $arguments += '--stage' }
if ($PackageRuntime) { $arguments += '--package-runtime' }
if ($Test) { $arguments += '--test' }
& node @arguments
if ($LASTEXITCODE -ne 0) { throw "SM9 native build failed ($LASTEXITCODE)" }
