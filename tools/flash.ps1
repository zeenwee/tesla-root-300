[CmdletBinding()]
param(
    [string]$Port = '',
    [int]$Baud = 0,
    [ValidateSet('auto', 's3', 'p4-16m', 'p4-32m')]
    [string]$Chip = 'auto',
    [switch]$Full,
    [switch]$DryRun,
    [string]$BuildDir = ''
)

# Flash the ESP32 LVM gadget firmware (multi-chip: S3 / P4-ETH-M / P4+C5 / P4+C6).
#   auto  : esptool flash-id reads chip + flash size and picks the image
#     s3      -> ESP32-S3   : bootloader@0x0 + partitions@0x8000 + app@0x10000 (preserves NVS); -Full = merged@0x0 (wipes NVS)
#     p4-16m  -> ESP32-P4 16MB (P4 + ESP32-C6 board)      : merged.bin @0x0 (wipes NVS)
#     p4-32m  -> ESP32-P4 32MB (P4-ETH-M / P4 + ESP32-C5): merged.bin @0x0 (wipes NVS)
# Detection (flash-id) leaves the chip in the bootloader stub (--after no-reset); the write below
# then attaches to that same connection with --before no-reset (no reset, no port re-enumeration).
# Only a manual -Chip (probe skipped) falls back to --before default-reset.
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
    Write-Host '未找到 Espressif 下载口 (VID_303A&PID_1001)。' -ForegroundColor Yellow
    Write-Host '请让板子进入下载模式：按住 BOOT 键 -> 点一下 RESET -> 松开 BOOT，然后重试。'
    exit 1
}

$probed = $false
if ($Chip -eq 'auto') {
    Write-Host "检测芯片与 Flash ($Port) ..."
    $probeOut = & $esptool --port $Port --before default-reset --after no-reset flash-id 2>&1 | Out-String
    Write-Host $probeOut
    if ($probeOut -match 'ESP32-P4') {
        $mb = 0
        if ($probeOut -match '(?i)flash\s*size[^0-9]{0,20}(\d+)\s*MB') { $mb = [int]$Matches[1] }
        if ($mb -ge 32) { $Chip = 'p4-32m' }
        elseif ($mb -ge 8) { $Chip = 'p4-16m' }
        else {
            Write-Host '检测到 ESP32-P4，但 flash-id 输出里没读出 Flash 容量；请用 -Chip p4-16m 或 -Chip p4-32m 手动指定。' -ForegroundColor Yellow
            exit 1
        }
    } elseif ($probeOut -match 'ESP32-S3') {
        $Chip = 's3'
    } else {
        Write-Host '无法自动识别芯片，请用 -Chip s3 | p4-16m | p4-32m 手动指定。' -ForegroundColor Yellow
        exit 1
    }
    $probed = $true
    Write-Host "识别结果 : $Chip"
}

$chipFlag = 'esp32s3'
$flashArgs = @()
$modeTxt = ''

if ($Chip -eq 's3') {
    $chipFlag = 'esp32s3'
    if ($Baud -le 0) { $Baud = 921600 }
    $dir = if ($BuildDir -match '\\s3$' -or $BuildDir -match '\\p4-') { $BuildDir } else { Join-Path $BuildDir 's3' }
    $boot   = Join-Path $dir 'esp32-lvm-gadget.ino.bootloader.bin'
    $part   = Join-Path $dir 'esp32-lvm-gadget.ino.partitions.bin'
    $app    = Join-Path $dir 'esp32-lvm-gadget.ino.bin'
    $merged = Join-Path $dir 'esp32-lvm-gadget.ino.merged.bin'
    if ($Full) {
        if (-not (Test-Path -LiteralPath $merged)) { throw "missing $merged (run tools\build.ps1 first)" }
        $flashArgs = @('write-flash', '0x0', $merged)
        $modeTxt = 'ESP32-S3 full image merged.bin @0x0 (wipes NVS)'
    } else {
        foreach ($p in @($boot, $part, $app)) {
            if (-not (Test-Path -LiteralPath $p)) { throw "missing $p (run tools\build.ps1 first)" }
        }
        $flashArgs = @('write-flash', '0x0', $boot, '0x8000', $part, '0x10000', $app)
        $modeTxt = 'ESP32-S3 preserve NVS (bootloader@0x0 + partitions@0x8000 + app@0x10000)'
    }
} else {
    $chipFlag = 'esp32p4'
    if ($Baud -le 0) { $Baud = 460800 }
    $dir = if ($Chip -eq 'p4-32m') { Join-Path $BuildDir 'p4-32m' } else { Join-Path $BuildDir 'p4-16m' }
    $merged = Join-Path $dir 'esp32-lvm-gadget.ino.merged.bin'
    if (-not (Test-Path -LiteralPath $merged)) { throw "missing $merged (run tools\build.ps1 -Variant $Chip first)" }
    $flashArgs = @('write-flash', '0x0', $merged)
    $modeTxt = "ESP32-P4 ($Chip) full image merged.bin @0x0 (wipes NVS)"
}

# After a probe the stub is still running: reuse that connection instead of resetting the chip
# (a reset on native-USB boards re-enumerates the port and drops the COM handle mid-connect).
$before = 'default-reset'
if ($probed) { $before = 'no-reset' }
$ea = @('--chip', $chipFlag, '--port', $Port, '--baud', "$Baud",
        '--before', $before, '--after', 'hard-reset') + $flashArgs

Write-Host "串口     : $Port"
Write-Host "模式     : $modeTxt"
if ($probed) { Write-Host '连接方式 : 探测后停在 bootloader，不复位直接接着刷（--before no-reset）' }
Write-Host ("命令     : esptool.exe " + ($ea -join ' '))
if ($DryRun) { Write-Host '(DryRun)'; exit 0 }

& $esptool @ea
if ($LASTEXITCODE) {
    Write-Host "烧录失败 (exit=$LASTEXITCODE)。可尝试：1) 重进下载模式（BOOT+RESET）后加 -Chip 手动指定再刷；2) 降速 -Baud 115200；3) 关掉占用串口的程序 / 换 USB 口直连" -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host '烧录成功，板子已重启进入新固件。' -ForegroundColor Green
if ($chipFlag -eq 'esp32p4') { Write-Host '提示：P4 为整片 merged 写入，NVS 已清空（需重新配置或依赖编译期默认值）。' }
exit 0
