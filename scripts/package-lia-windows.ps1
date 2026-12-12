#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $OutputPath,
    [string] $Binary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows -or [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Build the Windows x64 package on a Windows x64 host.'
}

$Root = Split-Path -Parent $PSScriptRoot
$SourcePi = Join-Path $Root 'pi'
$Target = 'x86_64-pc-windows-msvc'
$Manifest = Get-Content -LiteralPath (Join-Path $Root 'Cargo.toml') -Raw
$Version = [regex]::Match($Manifest, '(?m)^version = "([0-9A-Za-z.+-]+)"\s*$').Groups[1].Value
if (-not $Version) { throw 'LIA version is missing from Cargo.toml.' }
$Release = "lia-$Version-windows-x64"
if (-not $OutputPath) { $OutputPath = Join-Path $Root "target/$Release.zip" }
$OutputPath = [IO.Path]::GetFullPath($OutputPath, $PWD.ProviderPath)
if (Test-Path -LiteralPath $OutputPath) { throw "Archive already exists: $OutputPath" }
[void] [IO.Directory]::CreateDirectory((Split-Path -Parent $OutputPath))

if ($Binary) {
    $Binary = (Resolve-Path -LiteralPath $Binary).ProviderPath
} else {
    $SavedRustFlags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = "$SavedRustFlags -Ctarget-feature=+crt-static".Trim()
    Push-Location -LiteralPath $Root
    try {
        # DuckDB's C++ unity builds can require several GiB per compiler process.
        & cargo build --locked --release --target $Target --jobs 2 | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Windows x64 Rust build failed.' }
        $CargoTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
        $CargoTarget = [IO.Path]::GetFullPath($CargoTarget, $Root)
        $Binary = Join-Path $CargoTarget "$Target/release/lia.exe"
    } finally {
        Pop-Location
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $SavedRustFlags
    }
}
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "Missing LIA executable: $Binary" }

$Staging = Join-Path ([IO.Path]::GetTempPath()) ("lia-win-" + [guid]::NewGuid().ToString('N').Substring(0, 12))
[void] [IO.Directory]::CreateDirectory($Staging)
try {
    $NodeVersion = 'v24.22.3'
    $NodeArchive = "node-$NodeVersion-win-x64.zip"
    $Checksums = Get-Content -LiteralPath (Join-Path $SourcePi 'node-shasums.txt')
    $Pinned = @($Checksums | Where-Object { ($_ -split '\s+')[-1] -ceq $NodeArchive })
    if ($Pinned.Count -ne 1 -or ($Pinned[0] -split '\s+')[0] -cnotmatch '^[0-9a-f]{64}$') {
        throw "Missing pinned checksum for $NodeArchive."
    }
    $ExpectedHash = ($Pinned[0] -split '\s+')[0]
    $Download = Join-Path $Staging $NodeArchive
    Invoke-WebRequest -Uri "https://nodejs.org/dist/$NodeVersion/$NodeArchive" -OutFile $Download -MaximumRetryCount 2
    if ((Get-FileHash -LiteralPath $Download -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw 'Node.js archive did not match its pinned SHA-256.'
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($Download, $Staging)
    $NodeSource = Join-Path $Staging "node-$NodeVersion-win-x64"
    $Node = Join-Path $NodeSource 'node.exe'
    $Npm = Join-Path $NodeSource 'node_modules/npm/bin/npm-cli.js'

    $App = Join-Path $Staging $Release
    $AppPi = Join-Path $App 'pi'
    $NodeBin = Join-Path $AppPi 'node/bin'
    [void] [IO.Directory]::CreateDirectory($NodeBin)
    foreach ($Directory in @('config/skills', 'config/prompts')) {
        [void] [IO.Directory]::CreateDirectory((Join-Path $App $Directory))
    }
    Copy-Item -LiteralPath $Binary -Destination (Join-Path $App 'lia.exe')
    foreach ($File in @('LICENSE', 'README.md')) {
        Copy-Item -LiteralPath (Join-Path $Root $File) -Destination $App
    }
    foreach ($File in @('package.json', 'package-lock.json', 'PI.LICENSE')) {
        Copy-Item -LiteralPath (Join-Path $SourcePi $File) -Destination $AppPi
    }
    Copy-Item -LiteralPath (Join-Path $SourcePi 'extension') -Destination $AppPi -Recurse
    foreach ($Directory in @('skills', 'prompts')) {
        Copy-Item -LiteralPath (Join-Path $Root $Directory) -Destination $AppPi -Recurse
    }
    Copy-Item -LiteralPath $Node -Destination $NodeBin
    Copy-Item -LiteralPath (Join-Path $NodeSource 'LICENSE') -Destination (Join-Path $AppPi 'node')

    $NpmUser = Join-Path $Staging 'npm-user'
    $NpmGlobal = Join-Path $Staging 'npm-global'
    [IO.File]::WriteAllText($NpmUser, '')
    [IO.File]::WriteAllText($NpmGlobal, '')
    $NpmCache = if ($env:LIA_PACKAGE_CACHE) { Join-Path $env:LIA_PACKAGE_CACHE 'npm' } else { Join-Path $Root 'target/lia-package-cache/npm' }
    & $Node $Npm ci --prefix $AppPi --cache $NpmCache --userconfig $NpmUser --globalconfig $NpmGlobal `
        --omit=dev --ignore-scripts --no-bin-links --no-audit --no-fund --no-update-notifier | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Install the locked Pi dependencies failed.' }

    $AppNode = Join-Path $NodeBin 'node.exe'
    $Pi = Join-Path $AppPi 'node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js'
    $Package = Get-Content -LiteralPath (Join-Path $SourcePi 'package.json') -Raw | ConvertFrom-Json
    $ExpectedPi = $Package.dependencies.'@earendil-works/pi-coding-agent'
    $SavedPiProfile = $env:PI_CODING_AGENT_DIR
    $env:PI_CODING_AGENT_DIR = Join-Path $Staging 'version-profile'
    try {
        $ActualNode = & $AppNode --version
        if ($LASTEXITCODE -ne 0 -or $ActualNode -cne $NodeVersion) { throw "Expected Node.js $NodeVersion but found $ActualNode." }
        $ActualPi = & $AppNode $Pi --offline --version
        if ($LASTEXITCODE -ne 0 -or $ActualPi -cne $ExpectedPi) { throw "Expected Pi $ExpectedPi but found $ActualPi." }
    } finally {
        $env:PI_CODING_AGENT_DIR = $SavedPiProfile
    }

    & python (Join-Path $PSScriptRoot 'package-assets.py') $App $Target
    if ($LASTEXITCODE -ne 0) { throw 'Prepare package assets and third-party notices failed.' }
    $Zip = Join-Path $Staging "$Release.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($App, $Zip, [IO.Compression.CompressionLevel]::Optimal, $true)
    Move-Item -LiteralPath $Zip -Destination $OutputPath
    Write-Output $OutputPath
} finally {
    Remove-Item -LiteralPath $Staging -Recurse -Force
}
