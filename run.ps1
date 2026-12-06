# Inicia LCA Quantum Shield en http://localhost:8765
# Uso: .\run.ps1            (solo dominios públicos)
#      .\run.ps1 -Internal  (permite escanear IPs privadas, para auditorías internas)
param([switch]$Internal, [int]$Port = 8765)

Set-Location $PSScriptRoot
if ($Internal) { $env:LCA_ALLOW_PRIVATE = "1" }
Write-Host "LCA Quantum Shield -> http://localhost:$Port" -ForegroundColor Cyan
python -m uvicorn quantum_shield.main:app --host 127.0.0.1 --port $Port
