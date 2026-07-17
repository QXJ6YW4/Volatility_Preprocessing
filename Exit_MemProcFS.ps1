# Stops any running instance of MemProcFS
Stop-Process -Name "memprocfs" -Force -ErrorAction SilentlyContinue

Write-Host "[+] MemProcFS stopped and virtual drive unmounted." -ForegroundColor Green
