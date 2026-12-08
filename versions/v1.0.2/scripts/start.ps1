param(
    [int]$Port = 8085,
    [string]$HostAddress = "127.0.0.1"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Py = "$Root\.venv\Scripts\python.exe"

$selectedPort = & $Py -c @"
import socket, sys
preferred = int(sys.argv[1])
host = sys.argv[2]
candidates = [preferred, 8085, 8888, 9000, 8090] + list(range(8001, 8021))
seen = set()
for p in candidates:
    if p in seen:
        continue
    seen.add(p)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, p))
        print(p)
        sys.exit(0)
    except OSError:
        pass
    finally:
        s.close()
sys.exit(1)
"@ $Port $HostAddress

if ($LASTEXITCODE -ne 0 -or -not $selectedPort) {
    Write-Error "No free TCP port found on $HostAddress."
    exit 1
}

Write-Host "Starting NetMapper v1.0.1 on http://${HostAddress}:${selectedPort}" -ForegroundColor Cyan
& $Py -m uvicorn backend.app.main:app --host $HostAddress --port $selectedPort --reload
