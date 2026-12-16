$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ExtDir = Join-Path $RootDir "extension"
$OutXpi = Join-Path $RootDir "assets\shield.xpi"

if (-not $env:AMO_JWT_ISSUER -or -not $env:AMO_JWT_SECRET) {
    throw "AMO_JWT_ISSUER and AMO_JWT_SECRET must be set"
}

$StageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("blocker-xpi-stage-" + [Guid]::NewGuid().ToString("N"))
$ArtDir = Join-Path ([System.IO.Path]::GetTempPath()) ("blocker-xpi-art-" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Path $StageDir, $ArtDir -Force | Out-Null
    Copy-Item -Path (Join-Path $ExtDir "*") -Destination $StageDir -Recurse -Force

    $ManifestPath = Join-Path $StageDir "manifest.json"
    $Manifest = Get-Content -Raw -Path $ManifestPath | ConvertFrom-Json
    $Manifest.background = @{ scripts = @("background.js") }
    $Manifest | Add-Member -NotePropertyName "browser_specific_settings" -NotePropertyValue @{
        gecko = @{
            id = "blocker-shield@blocker.local"
            strict_min_version = "140.0"
            data_collection_permissions = @{ required = @("none") }
        }
    } -Force
    $Manifest | ConvertTo-Json -Depth 10 | Set-Content -Path $ManifestPath -Encoding UTF8

    npx --yes web-ext sign `
        --channel=unlisted `
        --source-dir="$StageDir" `
        --artifacts-dir="$ArtDir" `
        --api-key="$env:AMO_JWT_ISSUER" `
        --api-secret="$env:AMO_JWT_SECRET"

    $SignedXpi = Get-ChildItem -Path $ArtDir -Filter "*.xpi" -Recurse | Select-Object -First 1
    if (-not $SignedXpi) {
        throw "web-ext sign did not produce an .xpi artifact"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [System.IO.Compression.ZipFile]::OpenRead($SignedXpi.FullName)
    try {
        $HasSig = $Zip.Entries | Where-Object { $_.FullName -eq "META-INF/mozilla.rsa" }
        if (-not $HasSig) {
            throw "META-INF/mozilla.rsa missing from signed .xpi"
        }
    } finally {
        $Zip.Dispose()
    }

    New-Item -ItemType Directory -Path (Split-Path -Parent $OutXpi) -Force | Out-Null
    Copy-Item -Path $SignedXpi.FullName -Destination $OutXpi -Force
    Write-Host "Signed XPI copied byte-for-byte to $OutXpi"
} finally {
    Remove-Item -Path $StageDir, $ArtDir -Recurse -Force -ErrorAction SilentlyContinue
}
