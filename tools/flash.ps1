[CmdletBinding()]
param(
    [string]$Port = '',
    [int]$Baud = 921600,
    [switch]$Full,
    [string]$BuildDir = ''
)

# Flash the ESP32-S3 LVM gadget firmware.
# Default: write bootloader@0x0 + partitions@0x8000 + app@0x10000  (preserves NVS)
# -Full  : write merged.bin @0x0 (16 MB, wipes NVS)
# Board must be in ROM download mode: hold BOOT -> tap RESET -> release BOOT
#   (serial port USB\VID_303A&PID_1001).

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
if (-not $BuildDir) { $BuildDir = Join-Path $repo 'build' }

# locate esptool
$candidates = @(
    $env:ARDUINO_TOOLCHAIN,
    (Join-Path $repo 'toolchain'),
    (Join-Path (Split-Path $repo -Parent) 'toolchain')
) | Where-Object { $_ }

$esptool = $null
foreach ($tc in $candidates) {
    $c1 = Join-Path $tc 'esptool531\esptool-windows-amd64\esptool.exe'
    if (Test-Path -LiteralPath $c1 -PathType Leaf) { $esptool = $c1; break }
    $c2 = Get-ChildItem -Path (Join-Path $tc 'arduino15\packages\esp32\tools\esptool_py') -Recurse -Filter 'esptool.exe' -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($c2) { $esptool = $c2.FullName; break }
}
if (-not $esptool) {
    $cmd = Get-Command esptool.exe -ErrorAction SilentlyContinue
    if ($cmd) { $esptool = $cmd.Source }
}
if (-not $esptool) {
    throw 'esptool.exe not found: set ARDUINO_TOOLCHAIN or install esptool (https://github.com/espressif/esptool/releases)'
}

$boot   = Join-Path $BuildDir 'esp32-lvm-gadget.ino.bootloader.bin'
$part   = Join-Path $BuildDir 'esp32-lvm-gadget.ino.partitions.bin'
$app    = Join-Path $BuildDir 'esp32-lvm-gadget.ino.bin'
$merged = Join-Path $BuildDir 'esp32-lvm-gadget.ino.merged.bin'

if ($Full) {
    if (-not (Test-Path -LiteralPath $merged)) { throw "missing $merged (run tools\build.ps1 first)" }
    $flashArgs = @('write-flash', '0x0', $merged)
    $modeTxt = 'full image merged.bin @0x0 (wipes NVS)'
} else {
    foreach ($p in @($boot, $part, $app)) {
        if (-not (Test-Path -LiteralPath $p)) { throw "missing $p (run tools\build.ps1 first)" }
    }
    $flashArgs = @('write-flash', '0x0', $boot, '0x8000', $part, '0x10000', $app)
    $modeTxt = 'preserve NVS (bootloader@0x0 + partitions@0x8000 + app@0x10000)'
}

function Find-EspPort {
    $devs = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
        Where-Object { $_.PNPDeviceID -like 'USB\VID_303A&PID_1001*' -and $_.Name -match '\(COM(\d+)\)' }
    foreach ($d in $devs) {
        if ($d.Name -match '\(COM(\d+)\)') { return "COM$($Matches[1])" }
    }
    $ports = [System.IO.Ports.SerialPort]::GetPortNames()
    if ($ports.Count -eq 1) { return $ports[0] }
    return ''
}

if (-not $Port) { $Port = Find-EspPort }
if (-not $Port) {
    Write-Host 'ESP32-S3 download port (USB\VID_303A&PID_1001) not found.' -ForegroundColor Yellow
    Write-Host 'Put the board into ROM download mode: hold BOOT -> tap RESET -> release BOOT, then retry (or pass -Port COMx).'
    exit 1
}

Write-Host "Port   : $Port"
Write-Host "Mode   : $modeTxt"
Write-Host "esptool: $esptool"
Write-Host ""

& $esptool --chip esp32s3 --port $Port --baud $Baud --before default-reset --after hard-reset @flashArgs
if ($LASTEXITCODE) {
    Write-Host ""
    Write-Host "Flash failed (exit=$LASTEXITCODE). Try -Baud 115200." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Flash OK - board restarts into the new firmware." -ForegroundColor Green
Write-Host "Note: enter download mode again (BOOT + RESET) for the next flashing."
exit 0
