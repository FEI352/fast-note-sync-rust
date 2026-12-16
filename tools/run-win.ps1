$env:PATH = "C:\mingw64\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:FNS_DATA_DIR = "C:\fns-data"
$env:FNS_PORT = "18655"
$env:RUST_LOG = "fns_rust=info"
$p = Start-Process -FilePath "C:\fns-target\release\fns-rust.exe" -PassThru -RedirectStandardOutput "C:\fns-run.out" -RedirectStandardError "C:\fns-run.err"
Start-Sleep -Seconds 3
Write-Output "=== health ==="
try { (Invoke-WebRequest -Uri "http://127.0.0.1:18655/api/health" -UseBasicParsing -TimeoutSec 8).Content } catch { Write-Output ("ERR: " + $_.Exception.Message) }
Write-Output "=== stdout ==="
Get-Content "C:\fns-run.out" -ErrorAction SilentlyContinue | Select-Object -Last 5
Write-Output "=== stderr ==="
Get-Content "C:\fns-run.err" -ErrorAction SilentlyContinue | Select-Object -Last 5
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
