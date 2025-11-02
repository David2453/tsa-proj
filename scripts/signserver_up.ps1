Param(
    [string]$WorkerName = "tsaSigner",
    [string]$KeystorePassword = "david"
)

$ErrorActionPreference = "Stop"

function Wait-Port {
    param(
        [string]$TargetHost = 'localhost',
        [int]$Port = 8080,
        [int]$TimeoutSec = 120
    )
    $start = Get-Date
    while ((Get-Date) - $start -lt [TimeSpan]::FromSeconds($TimeoutSec)) {
        try {
            $client = New-Object Net.Sockets.TcpClient
            $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
            $success = $iar.AsyncWaitHandle.WaitOne(1000, $false)
            if ($success -and $client.Connected) {
                $client.EndConnect($iar)
                $client.Close()
                return $true
            }
            $client.Close()
        } catch {}
        Start-Sleep -Seconds 2
    }
    return $false
}

Write-Host "Pornesc SignServer CE cu docker-compose..." -ForegroundColor Cyan
docker compose up -d signserver | Out-Null

if (-not (Wait-Port -TargetHost 'localhost' -Port 8080 -TimeoutSec 180)) {
    Write-Warning "Portul 8080 nu a devenit disponibil in fereastra de timp. Continui oricum."
}

Write-Host "Aplic proprietatile workerului TSA..." -ForegroundColor Cyan
docker exec signserver-ce /opt/keyfactor/bin/signserver setproperties /mnt/config/tsa_worker.properties | Write-Output

Write-Host "Activez crypto token-ul (PKCS#12)..." -ForegroundColor Cyan
docker exec signserver-ce /opt/keyfactor/bin/signserver activatecryptotoken $WorkerName $KeystorePassword | Write-Output

Write-Host "Status worker:" -ForegroundColor Cyan
docker exec signserver-ce /opt/keyfactor/bin/signserver getstatus brief $WorkerName | Write-Output

Write-Host "Gata. Endpoint TSA (RFC 3161) prin GenericProcessServlet:" -ForegroundColor Green
Write-Host "  http://localhost:8080/signserver/process?workerName=$WorkerName" -ForegroundColor Green
