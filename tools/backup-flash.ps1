[CmdletBinding()]
param(
    [string]$Port = 'COM8',
    [string]$OutFile,
    [int]$ChunkSize = 0x40000,   # 256 KB per esptool read
    [int]$Retries = 5,
    [int]$Baud = 115200,
    [int]$TotalSize = 0x1000000  # 16 MB
)

# Optional chunked full-flash backup for ESP32-S3 over USB-Serial/JTAG.
# A single big "esptool read-flash" of 16 MB can be flaky over USB-Serial/JTAG,
# so this reads 256 KB chunks with retries and assembles the image locally.

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent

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
if (-not $esptool) { throw 'esptool.exe not found (set ARDUINO_TOOLCHAIN)' }

if (-not $OutFile) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $OutFile = Join-Path $repo "factory-backup-$stamp.bin"
}

Write-Host "esptool : $esptool"
Write-Host "port    : $Port  baud=$Baud  chunk=$ChunkSize  retries=$Retries"
Write-Host "output  : $OutFile"

$fs = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
try {
    $chunks = [int]($TotalSize / $ChunkSize)
    $ok = 0
    for ($i = 0; $i -lt $chunks; $i++) {
        $addr = $i * $ChunkSize
        $part = Join-Path $env:TEMP "esp_flash_chunk.bin"
        $done = $false
        for ($try = 1; $try -le $Retries -and -not $done; $try++) {
            $out = & $esptool --chip esp32s3 --port $Port --baud "$Baud" --before default-reset --after no-reset `
                read-flash ("0x{0:x}" -f $addr) ("0x{0:x}" -f $ChunkSize) $part 2>&1
            $code = $LASTEXITCODE
            $len = if (Test-Path -LiteralPath $part) { (Get-Item -LiteralPath $part).Length } else { 0 }
            if ($code -eq 0 -and $len -eq $ChunkSize) {
                $bytes = [System.IO.File]::ReadAllBytes($part)
                $fs.Position = $addr
                $fs.Write($bytes, 0, $bytes.Length)
                $done = $true
                $ok++
            } else {
                Start-Sleep -Milliseconds 400
            }
        }
        if (-not $done) { throw ("chunk 0x{0:x} failed after {1} tries" -f $addr, $Retries) }
        Write-Progress -Activity 'Backup flash' -Status ("0x{0:x} / 0x{1:x}" -f ($addr + $ChunkSize), $TotalSize) `
            -PercentComplete ([int](100.0 * ($i + 1) / $chunks))
    }
} finally {
    $fs.Close()
}

$size = (Get-Item -LiteralPath $OutFile).Length
$hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
Write-Host ""
Write-Host "backup done: $OutFile"
Write-Host "size=$size  chunks_ok=$ok/$chunks"
Write-Host "sha256=$hash"
if ($size -ne $TotalSize) { throw "backup size mismatch: $size != $TotalSize" }
