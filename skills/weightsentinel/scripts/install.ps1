# Install the latest weightsentinel release binary on Windows.
# Usage: powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/Lem4d/weightsentinel/main/skills/weightsentinel/scripts/install.ps1 | iex"
# Override the destination with $env:INSTALL_DIR.
$ErrorActionPreference = "Stop"

$repo = "Lem4d/weightsentinel"
$bin = "weightsentinel"
$installDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\weightsentinel" }
$headers = @{ "User-Agent" = "weightsentinel-installer" }

$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
$tag = $release.tag_name
$assetName = "$bin-$tag-x86_64-pc-windows-msvc.zip"
$asset = $release.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1
if (-not $asset) { throw "Asset $assetName not found in release $tag" }
$shaAsset = $release.assets | Where-Object { $_.name -eq "$assetName.sha256" } | Select-Object -First 1

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("weightsentinel-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $zip = Join-Path $tmp $assetName
    Write-Host "Downloading $assetName"
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -Headers $headers

    if ($shaAsset) {
        $shaFile = Join-Path $tmp "$assetName.sha256"
        Invoke-WebRequest -Uri $shaAsset.browser_download_url -OutFile $shaFile -Headers $headers
        $expected = ((Get-Content $shaFile -Raw).Trim() -split "\s+")[0].ToLower()
        $actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
        if ($expected -ne $actual) { throw "SHA256 mismatch: expected $expected, got $actual" }
        Write-Host "SHA256 verified"
    } else {
        Write-Warning "No .sha256 asset published for $assetName; checksum not verified"
    }

    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    $exe = Join-Path $installDir "$bin.exe"
    Copy-Item (Join-Path $tmp "$bin.exe") $exe -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Installed $exe ($(& $exe --version))"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$installDir*") {
    Write-Host "Add it to your PATH (current and future shells):"
    Write-Host ('  $env:Path = "{0};$env:Path"' -f $installDir)
    Write-Host ('  [Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path","User") + ";{0}", "User")' -f $installDir)
}
