$ErrorActionPreference = "Stop"

$crateDir = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $crateDir "..\..")).Path
$jniLibsDir = Join-Path $repoRoot "app\src\main\jniLibs"
$rulesDir = Join-Path $repoRoot "rules\yara"
$assetsYaraDir = Join-Path $repoRoot "app\src\main\assets\yara"
$devKeyDir = Join-Path $env:TEMP "separ-dev-signing"
$devKeyFile = Join-Path $devKeyDir "dev-ed25519.key"
$localPropsPath = Join-Path $repoRoot "local.properties"
$bundleVersion = "2026.12.31-dev"

Push-Location $crateDir
try {
    Write-Output "Building libsepar_yara_jni.so for arm64-v8a and x86_64..."
    cargo ndk -t arm64-v8a -t x86_64 -P 31 -o $jniLibsDir build --release
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    Write-Output "Compiling and signing rules/yara bundle..."
    $cliOutput = cargo run --release --bin compile_yarc -- $rulesDir $assetsYaraDir $bundleVersion $devKeyFile --create-key-if-missing
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    $cliOutput | ForEach-Object { Write-Output $_ }

    $pubKeyLine = ($cliOutput | Where-Object { $_ -match '^PUBKEY_HEX=([0-9a-f]{64})$' } | Select-Object -First 1)
    if (-not $pubKeyLine) {
        Write-Error "Failed to parse PUBKEY_HEX from compile_yarc output."
        exit 1
    }
    $pubKeyHex = $pubKeyLine.Substring("PUBKEY_HEX=".Length).Trim()

    $existingLines = @()
    if (Test-Path $localPropsPath) {
        $existingLines = Get-Content -Path $localPropsPath -Encoding UTF8 | Where-Object {
            $_ -notmatch '^\s*separ\.ruleBundlePubKeyHex\s*='
        }
    }
    $updatedLines = @($existingLines) + @("separ.ruleBundlePubKeyHex=$pubKeyHex")
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($localPropsPath, ($updatedLines -join "`n") + "`n", $utf8NoBom)
    Write-Output "Updated local.properties with separ.ruleBundlePubKeyHex."
}
finally {
    Pop-Location
}
