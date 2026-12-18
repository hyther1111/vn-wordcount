#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PreviousFlags = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location $RepoRoot
try {
    # Keep local source and dependency paths out of embedded Rust panic messages.
    # Cargo's encoded form preserves spaces in paths.
    $Flags = @()
    if ($PreviousFlags) { $Flags += $PreviousFlags }
    elseif ($env:RUSTFLAGS) { $Flags += $env:RUSTFLAGS -split '\s+' }
    $Flags += "--remap-path-prefix=$RepoRoot=/src"
    $Flags += "--remap-path-prefix=$HOME=/home"
    if ($env:CARGO_HOME) { $Flags += "--remap-path-prefix=$env:CARGO_HOME=/cargo" }
    $env:CARGO_ENCODED_RUSTFLAGS = $Flags -join [char]31

    Write-Host "[1/5] Building release vn-wordcount.exe (x86_64-pc-windows-msvc)..."
    cargo build --release --bin vn-wordcount --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "cargo build vn-wordcount failed with exit code $LASTEXITCODE" }

    Write-Host "[2/5] Building release krkr_vfs_probe (x64)..."
    cargo build --release -p krkr-vfs-probe --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "cargo build krkr-vfs-probe (x64) failed with exit code $LASTEXITCODE" }

    Write-Host "[3/5] Building release krkr_vfs_probe (x86)..."
    cargo build --release -p krkr-vfs-probe --target i686-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "cargo build krkr-vfs-probe (x86) failed with exit code $LASTEXITCODE" }

    $ExePath = Join-Path $RepoRoot "target\x86_64-pc-windows-msvc\release\vn-wordcount.exe"
    $ProbeX64Path = Join-Path $RepoRoot "target\x86_64-pc-windows-msvc\release\krkr_vfs_probe.dll"
    $ProbeX86Path = Join-Path $RepoRoot "target\i686-pc-windows-msvc\release\krkr_vfs_probe.dll"
    $KnownDbPath = Join-Path $RepoRoot "data\known_wordcounts.json"

    foreach ($p in @($ExePath, $ProbeX64Path, $ProbeX86Path, $KnownDbPath)) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Expected build artifact not found: $p"
        }
    }

    Write-Host "[4/5] Querying vn-wordcount.exe info --json..."
    $InfoRaw = & $ExePath info --json
    if ($LASTEXITCODE -ne 0) { throw "vn-wordcount.exe info --json failed with exit code $LASTEXITCODE" }
    $Info = ($InfoRaw -join "`n") | ConvertFrom-Json

    $ToolVersion = [string]$Info.tool_version
    $SchemaVersion = [int]$Info.schema_version
    $SupportedEnginesCount = [int]$Info.supported_engines_count

    if ([string]::IsNullOrWhiteSpace($ToolVersion)) {
        throw "info --json returned empty tool_version"
    }

    Write-Host "[5/5] Packaging dist/vn-wordcount-win64.zip and dist/manifest.json..."
    $DistDir = Join-Path $RepoRoot "dist"
    if (-not (Test-Path -LiteralPath $DistDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DistDir | Out-Null
    }

    $AssetName = "vn-wordcount-win64.zip"
    $ZipPath = Join-Path $DistDir $AssetName
    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ZipStream = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create)
    try {
        $Archive = New-Object System.IO.Compression.ZipArchive(
            $ZipStream,
            [System.IO.Compression.ZipArchiveMode]::Create,
            $false
        )
        try {
            $Entries = @(
                @{ Src = $ExePath; Entry = "vn-wordcount.exe" },
                @{ Src = $KnownDbPath; Entry = "known_wordcounts.json" },
                @{ Src = $ProbeX86Path; Entry = "probes/krkr_vfs_probe_x86.dll" },
                @{ Src = $ProbeX64Path; Entry = "probes/krkr_vfs_probe_x64.dll" }
            )
            foreach ($item in $Entries) {
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $Archive,
                    $item.Src,
                    $item.Entry,
                    [System.IO.Compression.CompressionLevel]::Optimal
                ) | Out-Null
            }
        }
        finally {
            $Archive.Dispose()
        }
    }
    finally {
        $ZipStream.Dispose()
    }

    $Sha256 = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    $ManifestObj = [ordered]@{
        version                 = $ToolVersion
        schema_version          = $SchemaVersion
        min_host_schema         = 1
        asset_name              = $AssetName
        sha256                  = $Sha256
        supported_engines_count = $SupportedEnginesCount
    }
    $ManifestJson = ($ManifestObj | ConvertTo-Json -Depth 4) + "`n"
    $ManifestPath = Join-Path $DistDir "manifest.json"
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, $Utf8NoBom)

    Write-Host ""
    Write-Host "Release bundle ready:"
    Write-Host "  ZIP     : $ZipPath ($((Get-Item -LiteralPath $ZipPath).Length) bytes)"
    Write-Host "  SHA-256 : $Sha256"
    Write-Host "  Manifest: $ManifestPath"
    Write-Host "  Version : $ToolVersion (schema=$SchemaVersion, engines=$SupportedEnginesCount)"
}
finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $PreviousFlags
    Pop-Location
}
