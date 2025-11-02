SignServer CE – configurare TSA (RFC 3161)

Scop
- Rulăm Keyfactor SignServer Community Edition în Docker și configurăm un worker „TimeStampSigner” folosind o cheie TSA dintr-un PKCS#12.

Ce pregătim local
- CA de test și certificat TSA: vezi `scripts/generate_tsa_certs.ps1`.
- Export în PKCS#12 pentru SignServer: `scripts/make_tsa_p12.ps1` creează `certs/tsa.p12` (include cheie + lanț).

Pregătire
- Asigură-te că ai Docker Desktop instalat și pornit.
- Rulează în PowerShell:
  - `pwsh -File scripts/generate_tsa_certs.ps1`
  - `pwsh -File scripts/make_tsa_p12.ps1 -Password changeit -Alias tsa`

Opțiuni de rulare
- Recomandat: folosește „quickstart”/„compose” oficial din repo-ul SignServer CE. Acesta include setări corecte și (opțional) integrare cu EJBCA pentru emiterea certificatului TSA. După ce oferi link-ul repo-ului și/sau permisiune de rețea, pot face fork/clone și să adaptez fișierele aici.
- Alternativ (avansat): rulezi un container SignServer CE izolat și configurezi manual workerul TimeStampSigner și tokenul PKCS#12 cu unealta CLI din container. Pașii exacti depind de versiunea imaginii; îți pot completa comenzile exacte după ce confirmăm versiunea imaginii din repo-ul oficial.

Test RFC 3161 (după ce TimeStampSigner este activ)
- Creează o cerere TSQ: `openssl ts -query -data test.txt -sha256 -cert -no_nonce -out test.tsq`
- Trimite cererea la endpointul TSA expus de SignServer (URL-ul depinde de configurare; frecvent este un endpoint dedicat workerului). Exemplu generic cu curl:
  `curl -H "Content-Type: application/timestamp-query" --data-binary @test.tsq http://localhost:8080/ -o test.tsr`
- Inspectează și verifică:
  - `openssl ts -reply -in test.tsr -text`
  - `openssl ts -verify -in test.tsr -data test.txt -CAfile certs/ca.crt.pem -untrusted certs/tsa.crt.pem`

Notă
- Pentru o configurare conformă la nivel enterprise, se recomandă integrarea cu EJBCA și emiterea certificatului TSA dintr-un profil cu EKU timeStamping. Pot automatiza acest flux odată ce pot accesa repo-ul oficial și imaginile Docker.

