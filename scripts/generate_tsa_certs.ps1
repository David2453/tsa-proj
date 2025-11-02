Param()

$ErrorActionPreference = "Stop"

if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "OpenSSL nu este instalat sau nu este în PATH. Instalează OpenSSL și reîncearcă."
}

$certsDir = Join-Path $PSScriptRoot "..\certs" | Resolve-Path -ErrorAction SilentlyContinue
if (-not $certsDir) { $certsDir = Join-Path $PSScriptRoot "..\certs" }
$opensslDir = Join-Path $PSScriptRoot "..\openssl" | Resolve-Path -ErrorAction SilentlyContinue
if (-not $opensslDir) { $opensslDir = Join-Path $PSScriptRoot "..\openssl" }

New-Item -ItemType Directory -Force -Path $certsDir | Out-Null
New-Item -ItemType Directory -Force -Path $opensslDir | Out-Null

$cnfPath = Join-Path $opensslDir "tsa_openssl.cnf"

# Scrie fișierul de extensii pentru certificatul TSA (RFC 3161)
$cnfContent = @"
[ v3_ts ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
"@
Set-Content -Path $cnfPath -Value $cnfContent -Encoding ascii

Push-Location $certsDir
try {
    if (-not (Test-Path "ca.key.pem")) {
        & openssl genrsa -out ca.key.pem 4096
    }
    if (-not (Test-Path "ca.crt.pem")) {
        & openssl req -x509 -new -nodes -key ca.key.pem -sha256 -days 3650 -subj "/C=RO/O=Dev CA/CN=Dev TSA Root CA" -out ca.crt.pem
    }

    if (-not (Test-Path "tsa.key.pem")) {
        & openssl genrsa -out tsa.key.pem 3072
    }
    & openssl req -new -key tsa.key.pem -subj "/C=RO/O=Dev TSA/CN=Local TSA" -out tsa.csr.pem
    if ($LASTEXITCODE -ne 0) { throw "Eșec la generarea CSR TSA" }

    & openssl x509 -req -in tsa.csr.pem -CA ca.crt.pem -CAkey ca.key.pem -CAcreateserial `
        -out tsa.crt.pem -days 825 -sha256 -extfile $cnfPath -extensions v3_ts
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path "tsa.crt.pem")) { throw "Eșec la emiterea certificatului TSA (verifică extensiile)" }

    if ((Test-Path "tsa.crt.pem") -and (Test-Path "ca.crt.pem")) {
        Get-Content tsa.crt.pem,ca.crt.pem | Set-Content tsa-chain.crt.pem
    }

    Write-Host "Certificate TSA generate in:`n  - $($certsDir)\ca.crt.pem (CA) `n  - $($certsDir)\tsa.crt.pem (TSA) `n  - $($certsDir)\tsa.key.pem (cheie privata TSA) `n  - $($certsDir)\tsa-chain.crt.pem (lant)" -ForegroundColor Green
}
finally {
    Pop-Location
}
