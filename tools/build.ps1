[CmdletBinding()]
param(
    # s3      : ESP32-S3 (16MB flash, 8MB OPI PSRAM)                -> build\s3
    # p4-16m  : ESP32-P4 + ESP32-C6 hosted Wi-Fi board (16MB flash)  -> build\p4-16m
    # p4-32m  : ESP32-P4-ETH-M (wired) + ESP32-P4 + ESP32-C5 (32MB)  -> build\p4-32m
    # all     : build every variant above
    [ValidateSet('s3', 'p4-16m', 'p4-32m', 'all')]
    [string]$Variant = 's3',
    [switch]$Clean,
    [string]$OutputDir
)

# Build the ESP32 LVM gadget firmware (v2, F1-F13) for S3 / P4.
# Requires: arduino-cli + ESP32 Arduino core 3.3.12 (with esp32s3 + esp32p4 toolchains).
# Point ARDUINO_TOOLCHAIN at the directory containing arduino-cli.exe and arduino15\ :
#   $env:ARDUINO_TOOLCHAIN = 'D:\arduino-toolchain'
#   pwsh -File tools\build.ps1 -Variant all

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$sketch = Join-Path $repo 'firmware\esp32-lvm-gadget'

$candidates = @(
    $env:ARDUINO_TOOLCHAIN,
    (Join-Path $repo 'toolchain'),
    (Join-Path (Split-Path $repo -Parent) 'toolchain')
) | Where-Object { $_ }

$toolchain = $candidates |
    Where-Object { Test-Path (Join-Path $_ 'arduino-cli.exe') -PathType Leaf } |
    Select-Object -First 1
if (-not $toolchain) {
    throw 'arduino-cli toolchain not found: set ARDUINO_TOOLCHAIN to a dir containing arduino-cli.exe + arduino15 (ESP32 core 3.3.12)'
}
$toolchain = (Resolve-Path $toolchain).Path
$cli = Join-Path $toolchain 'arduino-cli.exe'
$env:ARDUINO_DIRECTORIES_DATA = Join-Path $toolchain 'arduino15'

$variants = if ($Variant -eq 'all') { @('s3', 'p4-16m', 'p4-32m') } else { @($Variant) }
if ($OutputDir -and $variants.Count -gt 1) { throw '-OutputDir only works with a single -Variant' }

function Build-One([string]$v, [string]$outDir) {
    $fqbn = ''
    $buildPath = ''
    $extraProps = @()
    switch ($v) {
        's3' {
            $fqbn = 'esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB,' +
                    'USBMode=default,CDCOnBoot=default,MSCOnBoot=default,DFUOnBoot=default,' +
                    'FlashMode=qio,DebugLevel=none'
            $buildPath = Join-Path ([IO.Path]::GetTempPath()) 'tesla-root-300-build-s3'
        }
        'p4-16m' {
            $fqbn = 'esp32:esp32:esp32p4:ChipVariant=postv3,FlashSize=16M,PartitionScheme=app3M_fat9M_16MB,' +
                    'PSRAM=enabled,USBMode=default,CDCOnBoot=default,MSCOnBoot=default,DFUOnBoot=default,' +
                    'FlashMode=qio,DebugLevel=none'
            $buildPath = Join-Path ([IO.Path]::GetTempPath()) 'tesla-root-300-build-p4-16m'
        }
        'p4-32m' {
            $fqbn = 'esp32:esp32:esp32p4:ChipVariant=postv3,FlashSize=32M,PartitionScheme=app5M_fat24M_32MB,' +
                    'PSRAM=enabled,USBMode=default,CDCOnBoot=default,MSCOnBoot=default,DFUOnBoot=default,' +
                    'FlashMode=qio,DebugLevel=none'
            $buildPath = Join-Path ([IO.Path]::GetTempPath()) 'tesla-root-300-build-p4-32m'
            $extraProps += 'compiler.cpp.extra_flags=-DP4_VARIANT_32M'
            # C5 hosted slave: patched transport object + SDIO clock wrap (20 MHz for C5 boards)
            $c5Obj = Join-Path $repo 'tools\out\transport_drv_c5.o'
            if (-not (Test-Path -LiteralPath $c5Obj -PathType Leaf)) {
                New-Item -ItemType Directory -Force -Path (Split-Path $c5Obj -Parent) | Out-Null
                $patchPy = Join-Path $PSScriptRoot 'patch_c5_hosted.py'
                & python -B $patchPy --out $c5Obj
                if ($LASTEXITCODE) { throw 'patch_c5_hosted.py failed (python required)' }
            }
            $elfExtra = '-Wl,--wrap=esp_hosted_sdio_set_config ' + ($c5Obj -replace '\\', '/')
            $extraProps += "compiler.c.elf.extra_flags=$elfExtra"
        }
        default { throw "unknown variant $v" }
    }

    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $compileArgs = @(
        'compile',
        '--fqbn', $fqbn,
        '--build-path', $buildPath,
        '--output-dir', $outDir,
        '--warnings', 'default'
    )
    foreach ($p in $extraProps) { $compileArgs += @('--build-property', $p) }
    if ($Clean) { $compileArgs += '--clean' }

    Write-Host "`n=== [$v] Sketch : $sketch"
    Write-Host "=== [$v] FQBN   : $fqbn"
    foreach ($p in $extraProps) { Write-Host "=== [$v] PROP   : $p" }
    & $cli @compileArgs $sketch
    if ($LASTEXITCODE) { throw "arduino-cli compile failed for $v (exit $LASTEXITCODE)" }

    Write-Host "`n=== [$v] Build outputs ($outDir):"
    Get-ChildItem -Path $outDir -File | Select-Object Name, Length | Format-Table -AutoSize
}

foreach ($v in $variants) {
    $out = if ($OutputDir) { $OutputDir } else { Join-Path $repo "build\$v" }
    Build-One $v $out
}
