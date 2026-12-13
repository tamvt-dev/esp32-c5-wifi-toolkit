# Find toolchain — try multiple known locations
$tcPaths = @(
    "$env:USERPROFILE\.platformio\packages\toolchain-riscv32-esp\bin\riscv32-esp-elf-nm.exe",
    "C:\Users\$env:USERNAME\.platformio\packages\toolchain-riscv32-esp\bin\riscv32-esp-elf-nm.exe"
)
# Also search with version suffix
$tcSearch = Get-Item "$env:USERPROFILE\.platformio\packages\toolchain-riscv32-esp*\bin\riscv32-esp-elf-nm.exe" -EA SilentlyContinue
if ($tcSearch) { $tcPaths = @($tcSearch.FullName) + $tcPaths }

$nm = $null
foreach ($t in $tcPaths) {
    if (Test-Path $t) { $nm = $t; break }
}
if (-not $nm) {
    Write-Host "toolchain nm: $nm"
    Write-Host "Searching..."
    # Last resort: find in common PlatformIO dir
    $found = Get-ChildItem "$env:USERPROFILE\.platformio\packages" -Filter "riscv32-esp-elf-nm.exe" -Recurse -EA SilentlyContinue | Select-Object -First 1
    if ($found) { $nm = $found.FullName }
}
Write-Host "nm: $nm"

# Try common PlatformIO package locations
$candidates = @(
    "$env:USERPROFILE\.platformio\packages\framework-arduinoespressif32-libs\esp32c5\lib\libnet80211.a",
    "C:\Users\$env:USERNAME\.platformio\packages\framework-arduinoespressif32-libs\esp32c5\lib\libnet80211.a"
)

$libPath = $null
foreach ($c in $candidates) {
    if (Test-Path $c) { $libPath = $c; break }
}

if (-not $libPath) {
    # Fallback: search only in known package dir (not full recursive)
    $pkgDir = "$env:USERPROFILE\.platformio\packages"
    $libPath = Get-Item "$pkgDir\framework-arduinoespressif32-libs*\esp32c5\lib\libnet80211.a" `
               -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
}

if (-not $libPath) {
    Write-Host "[ERROR] libnet80211.a not found" -ForegroundColor Red
    Write-Host "        Expected at: ~\.platformio\packages\framework-arduinoespressif32-libs\esp32c5\lib\"
    exit 1
}

Write-Host "[FOUND] $libPath"
$backup = $libPath + ".orig"

if (-not (Test-Path $backup)) {
    Write-Host "[WARN] No backup (.orig) found — skipping restore" -ForegroundColor Yellow
    Write-Host "       First build will create backup automatically"
    exit 0
}

Copy-Item $backup $libPath -Force
Write-Host "[OK] Restored from backup" -ForegroundColor Green
Write-Host "     Now run: pio run -t upload"
