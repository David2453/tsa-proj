Param(
    [string]$Password = "david",
    [string]$Alias = "tsa"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "OpenSSL nu este instalat sau nu este în PATH. Instalează OpenSSL și reîncearcă."
}

$certsDir = Join-Path $PSScriptRoot "..\certs" | Resolve-Path -ErrorAction SilentlyContinue
if (-not $certsDir) { $certsDir = Join-Path $PSScriptRoot "..\certs" }

if (-not (Test-Path (Join-Path $certsDir "tsa.key.pem")) -or -not (Test-Path (Join-Path $certsDir "tsa.crt.pem"))) {
    Write-Error "Nu găsesc cheile/certificatul TSA. Rulează mai întâi scripts/generate_tsa_certs.ps1."
}

$p12Path = Join-Path $certsDir "tsa.p12"

Push-Location $certsDir
try {
    & openssl pkcs12 -export -name $Alias -inkey tsa.key.pem -in tsa.crt.pem -certfile ca.crt.pem -out $p12Path -passout "pass:$Password"
    Write-Host "Creat: $p12Path (parola: $Password, alias: $Alias)" -ForegroundColor Green
}
finally {
    Pop-Location
}

