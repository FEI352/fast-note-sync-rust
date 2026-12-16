$ErrorActionPreference = "Continue"
$env:PATH = "C:\mingw64\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
Set-Location "C:\fns-rust"
$env:CARGO_TARGET_DIR = "C:\fns-target"
$env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe"
$env:CC_x86_64_pc_windows_gnu = "C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe"
$env:AR_x86_64_pc_windows_gnu = "C:\mingw64\bin\ar.exe"
$env:RANLIB_x86_64_pc_windows_gnu = "C:\mingw64\bin\ranlib.exe"
Write-Output "=== cargo build --release ==="
$sw = [Diagnostics.Stopwatch]::StartNew()
& cargo build --release 2>&1 | Select-Object -Last 25 | Out-String | Write-Output
$sw.Stop()
Write-Output ("ELAPSED_SEC=" + [math]::Round($sw.Elapsed.TotalSeconds))
Write-Output ("EXIT=" + $LASTEXITCODE)
$bin = "C:\fns-target\release\fns-rust.exe"
if (Test-Path $bin) { Write-Output ("BIN=" + (Get-Item $bin).Length + " bytes") } else { Write-Output "NO_BIN" }
