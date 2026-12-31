$ErrorActionPreference = "Stop"

$crateDir = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $crateDir "..\..")).Path
$jniLibsDir = Join-Path $repoRoot "app\src\main\jniLibs"
$rulesDir = Join-Path $repoRoot "rules\yara"
$outYarc = Join-Path $repoRoot "app\src\main\assets\yara\bundled-rules.yarc"

Push-Location $crateDir
try {
    Write-Output "Building libsepar_yara_jni.so for arm64-v8a and x86_64..."
    cargo ndk -t arm64-v8a -t x86_64 -P 31 -o $jniLibsDir build --release
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    Write-Output "Compiling rules/yara into bundled-rules.yarc..."
    cargo run --release --bin compile_yarc -- $rulesDir $outYarc
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
finally {
    Pop-Location
}
