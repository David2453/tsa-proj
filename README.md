# TSA Docker Playground

Acest repo conține un mediu de lucru pentru o Autoritate de Timestamp (TSA) bazată pe standardul RFC 3161, construită în jurul Keyfactor SignServer Community Edition și orchestrat cu Docker Compose. Include certificate de test, scripturi de generare și o aplicație web minimală pentru a formula și verifica cereri TSA.

## Cerințe
- Docker și Docker Compose
- OpenSSL instalat local pentru testare
- Distribuția SignServer CE (nu este păstrată în repository – vezi mai jos cum o adaugi)

## Configurare rapidă
1. Clonează repository-ul.
2. Descarcă arhiva SignServer CE de pe site-ul Keyfactor și extrage conținutul în directorul `signserver-ce/` (directorul este ignorat de Git, dar este citit de `docker-compose.yml`).
3. Rulează `scripts/generate_tsa_certs.ps1` pentru a crea rapid certificatul și cheile TSA de test (folosește PowerShell).
4. Pornește serviciile: `docker compose up --build`.
5. Accesează interfața web la `http://localhost:5000` și trimite fișiere pentru timestamp.

## Structură
- `docker-compose.yml` – orchestrează containerele SignServer, baza de date și aplicația web.
- `certs/` – certificatele și cheile TSA folosite în testele locale.
- `scripts/` – scripturi PowerShell pentru generarea certificatelor și pornirea SignServer.
- `openssl/tsa_openssl.cnf` – extensii X.509 folosite la generarea certificatului TSA.
- `docs/` – ghiduri detaliate pentru configurarea SignServer și pentru scenarii de test (`docs/TESTING.md`).
- `tsa-web/` – aplicație Flask care produce cereri RFC 3161 și verifică răspunsurile.

## Testare
Pașii practici pentru a genera fișiere `.tsq`/`.tsr` și a verifica un răspuns TSA sunt documentați în `docs/TESTING.md`. Exemple rapide:

```bash
openssl ts -query -data document.bin -no_nonce -sha256 -cert -out request.tsq
curl -k -H "Content-Type: application/timestamp-query" --data-binary @request.tsq http://localhost:8080/tsa >> response.tsr
openssl ts -verify -data document.bin -in response.tsr -CAfile certs/tsa-chain.crt.pem -untrusted certs/tsa.crt.pem
```

## Notă despre SignServer CE
Directorul `signserver-ce/` nu este versionat pentru a evita includerea artefactelor binare de dimensiuni mari. Docker Compose presupune că fișierele sunt prezente local; dacă actualizezi distribuția, revizuiește variabilele din `docker-compose.yml` pentru a le face să corespundă noii versiuni.

## Resurse utile
- [RFC 3161 – Time-Stamp Protocol (TSP)](https://www.rfc-editor.org/rfc/rfc3161)
- [Keyfactor SignServer Community Edition](https://www.keyfactor.com/open-source/signserver/)
- Documentația internă: `docs/SIGNSERVER.md`, `docs/TESTING.md`
