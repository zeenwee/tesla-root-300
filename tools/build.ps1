[CmdletBinding()]
param(
    [switch]$Clean,
    [string]$OutputDir = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build')
)

# Build the ESP32-S3 LVM gadget firmware (v2, F1-F8).
# Requires: arduino-cli + ESP32 Arduino core 3.3.12 (with esp32s3 toolchain).
# Point ARDUINO_TOOLCHAIN at the directory containing arduino-cli.exe and arduino15\ :
#   $env:ARDUINO_TOOLCHAIN = 'D:\arduino-toolchain'
#   pwsh -File tools\build.ps1

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent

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

$sketch = Join-Path $repo 'firmware\esp32-lvm-gadget'
$buildPath = Join-Path ([IO.Path]::GetTempPath()) 'tesla-root-300-build'

# Arduino IDE equivalents:
#   Board                ESP32S3 Dev Module
#   Flash Size           16MB (128Mb)
#   PSRAM                OPI PSRAM
#   Partition Scheme     16M Flash (3MB APP/9.9MB FATFS)
#   USB Mode             USB-OTG (TinyUSB)
#   USB CDC On Boot      Disabled
#   USB MSC On Boot      Disabled
#   USB DFU On Boot      Disabled
$fqbn = 'esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB,' +
        'USBMode=default,CDCOnBoot=default,MSCOnBoot=default,DFUOnBoot=default,' +
        'FlashMode=qio,DebugLevel=none'

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$compileArgs = @(
    'compile',
    '--fqbn', $fqbn,
    '--build-path', $buildPath,
    '--output-dir', $OutputDir,
    '--warnings', 'default'
)
if ($Clean) { $compileArgs += '--clean' }

Write-Host "Sketch : $sketch"
Write-Host "FQBN   : $fqbn"
& $cli @compileArgs $sketch
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Write-Host "`nBuild outputs ($OutputDir):"
Get-ChildItem -Path $OutputDir -File | Select-Object Name, Length | Format-Table -AutoSize
