Testare end-to-end TSA cu OpenSSL

Precondiții
- Ai un TSA rulând. Pentru SignServer CE endpointul implicit este:
  `http://localhost:8080/signserver/process?workerName=tsaSigner`
  (acceptă `application/timestamp-query` și răspunde cu `application/timestamp-reply`).
- În directorul `certs/` există fișierele generate de script: `ca.crt.pem`, `tsa.crt.pem`, `tsa-chain.crt.pem`.

Pași de test (PowerShell sau Bash)
- Creează un fișier de test: `echo Hello > test.txt` (PowerShell: `Set-Content test.txt "Hello"`)
- Creează o cerere de timestamp (TSQ):
  `openssl ts -query -data test.txt -sha256 -cert -no_nonce -out test.tsq`
- Trimite cererea la TSA și salvează răspunsul (TSR):
  - PowerShell:
    `Invoke-WebRequest -Uri "http://localhost:8080/signserver/process?workerName=tsaSigner" -Method Post -ContentType "application/timestamp-query" -InFile test.tsq -OutFile test.tsr`
  - Bash/curl:
    `curl -sS -H "Content-Type: application/timestamp-query" --data-binary @test.tsq "http://localhost:8080/signserver/process?workerName=tsaSigner" -o test.tsr`
- Inspectează răspunsul: `openssl ts -reply -in test.tsr -text`
- Verifică criptografic răspunsul:
  `openssl ts -verify -in test.tsr -data test.txt -CAfile certs/ca.crt.pem -untrusted certs/tsa.crt.pem`

Note
- Dacă TSA-ul tău expune alt port sau alt path (ex.: `/tsa`), ajustează URL-ul în comenzile de test.
- Unele servere impun folosirea unui OID de politică specific. Poți specifica OID în cerere cu `-policy <OID>` la comanda `openssl ts -query` dacă e necesar.
