import base64
import cgi
import hashlib
import io
import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

DEFAULT_ENDPOINT = "http://signserver:8080/signserver/process?workerName=tsaSigner"
INDEX_HTML = """<!doctype html>
<html lang="ro">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TSA Web UI</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
    body { margin: 0 auto; padding: 2.5rem 1.5rem; max-width: 60rem; line-height: 1.6; }
    h1 { margin-bottom: 0.25rem; }
    p.lead { margin-top: 0; color: #666; }
    form { margin-top: 2rem; padding: 1.5rem; border: 1px solid #ddd; border-radius: 0.75rem; display: grid; gap: 1rem; background: rgba(0,0,0,0.02); }
    fieldset { border: 0; padding: 0; margin: 0; display: grid; gap: 0.5rem; }
    label { font-weight: 600; }
    input[type="file"], select, button { font: inherit; padding: 0.5rem; }
    button { cursor: pointer; font-weight: 600; border-radius: 0.5rem; border: none; background: #2f6fed; color: white; padding: 0.75rem 1rem; }
    button:disabled { cursor: wait; opacity: 0.7; }
    .result { margin-top: 2rem; padding: 1.5rem; border-radius: 0.75rem; border: 1px solid #2f6fed33; background: rgba(47,111,237,0.08); display: none; }
    .result.error { border-color: #d9534f55; background: rgba(217,83,79,0.12); }
    .result pre { white-space: pre-wrap; background: rgba(0,0,0,0.04); padding: 1rem; border-radius: 0.5rem; margin-top: 1rem; font-size: 0.9rem; }
    code { font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; }
    .meta { font-size: 0.95rem; }
    .meta strong { display: inline-block; min-width: 11rem; }
    .actions { margin-top: 1rem; display: flex; flex-wrap: wrap; gap: 1rem; align-items: center; }
    a.download { padding: 0.5rem 0.75rem; border-radius: 0.5rem; background: #1b8b4b; color: white; text-decoration: none; font-weight: 600; }
    footer { margin-top: 3rem; font-size: 0.85rem; color: #777; }
    form.secondary { margin-top: 3rem; border-color: #bbb; background: rgba(0,0,0,0.03); }
  </style>
</head>
<body>
  <h1>Autoritate de marcare temporală</h1>
  <p class="lead">Încarcă un fișier, iar aplicația va calcula hash-ul, va crea o cerere RFC&nbsp;3161 și o va trimite către TSA-ul din container.</p>

  <form id="tsa-form">
    <fieldset>
      <label for="file">Fișier de marcat</label>
      <input id="file" name="file" type="file" required>
    </fieldset>
    <fieldset>
      <label for="hashAlgorithm">Algoritm hash</label>
      <select id="hashAlgorithm" name="hashAlgorithm">
        <option value="sha256" selected>SHA-256 (implicit)</option>
        <option value="sha384">SHA-384</option>
        <option value="sha512">SHA-512</option>
      </select>
    </fieldset>
    <button type="submit">Generează timestamp</button>
  </form>

  <section id="result" class="result"></section>

  <form id="verify-form" class="secondary">
    <h2>Verifică un răspuns TSR</h2>
    <fieldset>
      <label for="verify-data">Fișierul original</label>
      <input id="verify-data" name="dataFile" type="file" required>
    </fieldset>
    <fieldset>
      <label for="verify-tsr">Răspuns TSR</label>
      <input id="verify-tsr" name="tsrFile" type="file" accept=".tsr,application/timestamp-reply" required>
    </fieldset>
    <button type="submit">Verifică autenticitatea</button>
  </form>

  <section id="verify-result" class="result"></section>

  <footer>
    <p>Pentru verificare manuală: salvați fișierul TSR și folosiți <code>openssl ts -reply -in raspuns.tsr -text</code> urmat de <code>openssl ts -verify</code> cu certificatul TSA.</p>
  </footer>

  <script>
    const form = document.getElementById("tsa-form");
    const resultEl = document.getElementById("result");
    const verifyForm = document.getElementById("verify-form");
    const verifyResultEl = document.getElementById("verify-result");

    const HTML_ESCAPE = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#039;"
    };

    function escapeHtml(value) {
      return String(value ?? "").replace(/[&<>"']/g, (character) => HTML_ESCAPE[character]);
    }

    function resetResult() {
      resultEl.style.display = "none";
      resultEl.classList.remove("error");
      resultEl.innerHTML = "";
    }

    function showError(message) {
      resultEl.style.display = "block";
      resultEl.classList.add("error");
      resultEl.innerHTML = "<strong>Eroare:</strong> " + escapeHtml(message);
    }

    function showSuccess(data) {
      const meta = [
        "<div class='meta'><strong>Fișier:</strong> " + escapeHtml(data.filename) + "</div>",
        "<div class='meta'><strong>Algoritm:</strong> " + escapeHtml(data.hashAlgorithm.toUpperCase()) + "</div>",
        "<div class='meta'><strong>Hash:</strong> <code>" + escapeHtml(data.digest) + "</code></div>",
        "<div class='meta'><strong>Dimensiune TSQ:</strong> " + escapeHtml(data.tsqSize) + " octeți</div>",
        "<div class='meta'><strong>Dimensiune TSR:</strong> " + escapeHtml(data.tsrSize) + " octeți</div>"
      ].join("");

      const binary = atob(data.tsrBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      const blob = new Blob([bytes], { type: "application/timestamp-reply" });
      const url = URL.createObjectURL(blob);

      resultEl.style.display = "block";
      resultEl.classList.remove("error");
      resultEl.innerHTML = [
        "<h2>Timestamp generat cu succes</h2>",
        meta,
        "<div class='actions'><a class='download' href='" + url + "' download='" + escapeHtml(data.downloadName) + "'>Descarcă răspuns TSR</a>",
        "<button type='button' id='view-tsq'>Descarcă cererea TSQ</button></div>"
      ].join("");

      const tsqButton = document.getElementById("view-tsq");
      tsqButton.addEventListener("click", () => {
        const tsqBinary = atob(data.tsqBase64);
        const tsqBytes = new Uint8Array(tsqBinary.length);
        for (let i = 0; i < tsqBinary.length; i += 1) {
          tsqBytes[i] = tsqBinary.charCodeAt(i);
        }
        const tsqBlob = new Blob([tsqBytes], { type: "application/timestamp-query" });
        const tsqUrl = URL.createObjectURL(tsqBlob);
        const tmpLink = document.createElement("a");
        tmpLink.href = tsqUrl;
        tmpLink.download = data.downloadName.replace(/\\.tsr$/i, "") + ".tsq";
        document.body.appendChild(tmpLink);
        tmpLink.click();
        document.body.removeChild(tmpLink);
        URL.revokeObjectURL(tsqUrl);
      }, { once: true });
    }

    function resetVerify() {
      verifyResultEl.style.display = "none";
      verifyResultEl.classList.remove("error");
      verifyResultEl.innerHTML = "";
    }

    function showVerifyError(message) {
      verifyResultEl.style.display = "block";
      verifyResultEl.classList.add("error");
      verifyResultEl.innerHTML = "<strong>Eroare verificare:</strong> " + escapeHtml(message);
    }

    function showVerifySuccess(data) {
      const details = data.details || {};
      const meta = [
        "<div class='meta'><strong>Fișier original:</strong> " + escapeHtml(data.documentFilename) + "</div>",
        "<div class='meta'><strong>Răspuns TSR:</strong> " + escapeHtml(data.tsrFilename) + "</div>"
      ];
      if (details.hashAlgorithm) {
        meta.push("<div class='meta'><strong>Algoritm:</strong> " + escapeHtml(details.hashAlgorithm.toUpperCase()) + "</div>");
      }
      if (details.policy) {
        meta.push("<div class='meta'><strong>Policy OID:</strong> " + escapeHtml(details.policy) + "</div>");
      }
      if (details.serial) {
        meta.push("<div class='meta'><strong>Serial:</strong> " + escapeHtml(details.serial) + "</div>");
      }
      if (details.time) {
        meta.push("<div class='meta'><strong>Timp:</strong> " + escapeHtml(details.time) + "</div>");
      }
      if (details.tsa) {
        meta.push("<div class='meta'><strong>TSA:</strong> " + escapeHtml(details.tsa) + "</div>");
      }

      verifyResultEl.style.display = "block";
      verifyResultEl.classList.remove("error");
      verifyResultEl.innerHTML = [
        "<h2>Verificare reușită</h2>",
        "<p>" + escapeHtml(data.message || "Timestamp-ul este valid.") + "</p>",
        meta.join(""),
        data.rawText ? "<details><summary>Detalii complete OpenSSL</summary><pre>" + escapeHtml(data.rawText) + "</pre></details>" : ""
      ].join("");
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      resetResult();

      const fileInput = document.getElementById("file");
      if (!fileInput.files || fileInput.files.length === 0) {
        showError("Selectează un fișier.");
        return;
      }
      const submitButton = form.querySelector("button[type='submit']");
      submitButton.disabled = true;
      submitButton.textContent = "Se procesează...";

      try {
        const formData = new FormData(form);
        const response = await fetch("/api/timestamp", {
          method: "POST",
          body: formData
        });
        const payload = await response.json();
        if (!response.ok) {
          const message = payload && payload.error ? payload.error : "A apărut o eroare neașteptată.";
          throw new Error(message);
        }
        showSuccess(payload);
      } catch (error) {
        showError(error.message);
      } finally {
        submitButton.disabled = false;
        submitButton.textContent = "Generează timestamp";
      }
    });

    verifyForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      resetVerify();

      const dataInput = document.getElementById("verify-data");
      const tsrInput = document.getElementById("verify-tsr");
      if (!dataInput.files || dataInput.files.length === 0) {
        showVerifyError("Încarcă fișierul original folosit la marcare.");
        return;
      }
      if (!tsrInput.files || tsrInput.files.length === 0) {
        showVerifyError("Încarcă răspunsul TSR.");
        return;
      }

      const submitButton = verifyForm.querySelector("button[type='submit']");
      submitButton.disabled = true;
      submitButton.textContent = "Se verifică...";

      try {
        const formData = new FormData(verifyForm);
        const response = await fetch("/api/verify", {
          method: "POST",
          body: formData
        });
        const payload = await response.json();
        if (!response.ok) {
          const message = payload && payload.error ? payload.error : "Verificarea a eșuat.";
          throw new Error(message);
        }
        showVerifySuccess(payload);
      } catch (error) {
        showVerifyError(error.message);
      } finally {
        submitButton.disabled = false;
        submitButton.textContent = "Verifică autenticitatea";
      }
    });
  </script>
</body>
</html>
"""

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", 5 * 1024 * 1024))
HASH_ALGORITHMS = {"sha256", "sha384", "sha512"}
TSA_ENDPOINT = os.getenv("TSA_ENDPOINT", DEFAULT_ENDPOINT)
SERVER_PORT = int(os.getenv("PORT", "5000"))
CA_CERT_PATH = os.getenv("CA_CERT_FILE", "/certs/ca.crt.pem")
TSA_CERT_PATH = os.getenv("TSA_CERT_FILE", "/certs/tsa.crt.pem")


def _safe_filename(name: str) -> str:
    base = os.path.basename(name or "")
    stripped = "".join(ch for ch in base if ch.isalnum() or ch in ("-", "_", "."))
    return stripped or "timestamp"


class TSARequestHandler(BaseHTTPRequestHandler):
    server_version = "TSAWeb/1.0"

    def _write_response(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        if content_type.startswith("application/json"):
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            self._write_response(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif self.path == "/healthz":
            payload = json.dumps({"status": "ok"}).encode("utf-8")
            self._write_response(200, payload, "application/json")
        else:
            self._write_response(404, b"Not Found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/timestamp":
            self._handle_timestamp()
        elif self.path == "/api/verify":
            self._handle_verify()
        else:
            self._write_response(404, b"Not Found", "text/plain; charset=utf-8")

    def _handle_timestamp(self) -> None:
        field_storage = self._read_multipart()
        if field_storage is None:
            return

        file_item, file_bytes = self._extract_upload(
            field_storage,
            field_name="file",
            missing_error="Lipsește fișierul trimis.",
            empty_error="Fișierul este gol.",
            size_error="Fișierul depășește limita admisă.",
        )
        if file_item is None or file_bytes is None:
            return

        requested_alg = field_storage.getfirst("hashAlgorithm", "sha256").lower()
        if requested_alg not in HASH_ALGORITHMS:
            self._json_error("Algoritm hash nesuportat.", status=400)
            return

        digest_hex = hashlib.new(requested_alg, file_bytes).hexdigest()

        try:
            tsq_process = subprocess.run(
                ["openssl", "ts", "-query", "-digest", digest_hex, f"-{requested_alg}", "-cert", "-no_nonce"],
                input=None,
                capture_output=True,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or b"").decode("utf-8", "ignore")
            self.log_error("OpenSSL failed: %s", stderr.strip())
            self._json_error("Generarea cererii RFC3161 a eșuat. Verifică logurile pentru detalii.", status=500)
            return

        tsq_bytes = tsq_process.stdout
        if not tsq_bytes:
            self._json_error("OpenSSL nu a produs o cerere validă.", status=500)
            return

        tsa_request = urllib.request.Request(
            TSA_ENDPOINT,
            data=tsq_bytes,
            headers={"Content-Type": "application/timestamp-query"},
        )

        try:
            with urllib.request.urlopen(tsa_request, timeout=30) as response:
                tsr_bytes = response.read()
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", "ignore")
            self.log_error("TSA HTTP error (%s): %s", exc.code, error_body)
            self._json_error("TSA a răspuns cu o eroare HTTP.", status=502)
            return
        except urllib.error.URLError as exc:
            self.log_error("Failed to contact TSA: %s", exc)
            self._json_error("Nu am reușit să contactăm serviciul TSA.", status=502)
            return

        if not tsr_bytes:
            self._json_error("Răspunsul TSA este gol.", status=502)
            return

        filename = _safe_filename(getattr(file_item, "filename", "") or "fisier")
        download_name = f"{filename}.tsr" if not filename.lower().endswith(".tsr") else filename

        payload = {
            "filename": filename,
            "hashAlgorithm": requested_alg,
            "digest": digest_hex,
            "tsqSize": len(tsq_bytes),
            "tsrSize": len(tsr_bytes),
            "downloadName": download_name,
            "tsqBase64": base64.b64encode(tsq_bytes).decode("ascii"),
            "tsrBase64": base64.b64encode(tsr_bytes).decode("ascii"),
        }

        self._write_response(200, json.dumps(payload).encode("utf-8"), "application/json")

    def _handle_verify(self) -> None:
        if CA_CERT_PATH and not os.path.isfile(CA_CERT_PATH):
            self._json_error("Certificatul CA pentru verificare nu este disponibil în container.", status=500)
            return
        if TSA_CERT_PATH and TSA_CERT_PATH.strip() and not os.path.isfile(TSA_CERT_PATH):
            self._json_error("Certificatul TSA pentru verificare nu este disponibil în container.", status=500)
            return

        field_storage = self._read_multipart()
        if field_storage is None:
            return

        data_item, data_bytes = self._extract_upload(
            field_storage,
            field_name="dataFile",
            missing_error="Încarcă fișierul original folosit la marcare.",
            empty_error="Fișierul original este gol.",
            size_error="Fișierul original depășește limita admisă.",
        )
        if data_item is None or data_bytes is None:
            return

        tsr_item, tsr_bytes = self._extract_upload(
            field_storage,
            field_name="tsrFile",
            missing_error="Încarcă răspunsul TSR.",
            empty_error="Fișierul TSR este gol.",
            size_error="Fișierul TSR depășește limita admisă.",
        )
        if tsr_item is None or tsr_bytes is None:
            return

        with tempfile.NamedTemporaryFile(delete=False) as data_tmp:
            data_tmp.write(data_bytes)
            data_path = data_tmp.name
        with tempfile.NamedTemporaryFile(delete=False) as tsr_tmp:
            tsr_tmp.write(tsr_bytes)
            tsr_path = tsr_tmp.name

        tsr_text = ""
        verify_cmd = ["openssl", "ts", "-verify", "-in", tsr_path, "-data", data_path]
        if CA_CERT_PATH:
            verify_cmd.extend(["-CAfile", CA_CERT_PATH])
        if TSA_CERT_PATH and TSA_CERT_PATH.strip():
            verify_cmd.extend(["-untrusted", TSA_CERT_PATH])

        try:
            subprocess.run(verify_cmd, capture_output=True, check=True)
            try:
                details_proc = subprocess.run(
                    ["openssl", "ts", "-reply", "-in", tsr_path, "-text"], capture_output=True, check=True
                )
                tsr_text = (details_proc.stdout or b"").decode("utf-8", "ignore")
            except subprocess.CalledProcessError as exc:
                self.log_error("Failed to read TSR details: %s", exc)
                tsr_text = ""
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or exc.stdout or b"").decode("utf-8", "ignore").strip()
            first_line = stderr.splitlines()[0] if stderr else "OpenSSL a raportat o eroare de verificare."
            self.log_error("Verification failed: %s", stderr)
            self._json_error(f"Timestamp invalid: {first_line}", status=400)
            return
        finally:
            for tmp_path in (data_path, tsr_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        tsr_filename = _safe_filename(getattr(tsr_item, "filename", "") or "timestamp.tsr")
        document_filename = _safe_filename(getattr(data_item, "filename", "") or "document")

        payload = {
            "valid": True,
            "message": "Timestamp-ul este valid și corespunde fișierului încărcat.",
            "documentFilename": document_filename,
            "tsrFilename": tsr_filename,
            "details": self._parse_tsr_details(tsr_text),
            "rawText": tsr_text,
        }

        self._write_response(200, json.dumps(payload).encode("utf-8"), "application/json")

    def _read_multipart(self) -> cgi.FieldStorage | None:
        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length <= 0:
            self._json_error("Cererea nu conține date.", status=400)
            return None

        total_limit = MAX_UPLOAD_BYTES * 3
        if content_length > total_limit:
            self._json_error("Fișierul sau cererea sunt prea mari.", status=413)
            return None

        try:
            raw_body = self.rfile.read(content_length)
            if len(raw_body) > total_limit:
                self._json_error("Fișierul este prea mare.", status=413)
                return None
            field_storage = cgi.FieldStorage(
                fp=io.BytesIO(raw_body),
                headers=self.headers,
                environ={"REQUEST_METHOD": "POST", "CONTENT_TYPE": self.headers.get("Content-Type", "")},
                keep_blank_values=True,
            )
        except (ValueError, OSError, TypeError) as exc:
            self.log_error("Failed to parse multipart payload: %s", exc)
            self._json_error("Nu am putut procesa cererea trimisă.", status=400)
            return None

        return field_storage

    def _extract_upload(
        self,
        field_storage: cgi.FieldStorage,
        field_name: str,
        *,
        missing_error: str,
        empty_error: str,
        size_error: str | None = None,
    ) -> tuple[cgi.FieldStorage, bytes] | tuple[None, None]:
        if field_name not in field_storage:
            self._json_error(missing_error, status=400)
            return None, None

        item = field_storage[field_name]
        if isinstance(item, list):
            item = item[0]
        file_obj = getattr(item, "file", None)
        if file_obj is None:
            self._json_error("Fișierul trimis este invalid.", status=400)
            return None, None

        try:
            file_obj.seek(0)
        except Exception:  # noqa: BLE001
            pass
        file_bytes = file_obj.read()
        if not file_bytes:
            self._json_error(empty_error, status=400)
            return None, None
        if len(file_bytes) > MAX_UPLOAD_BYTES:
            self._json_error(size_error or "Fișierul depășește limita admisă.", status=413)
            return None, None

        return item, file_bytes

    def _parse_tsr_details(self, text: str) -> dict[str, str]:
        details: dict[str, str] = {}
        if not text:
            return details
        for line in text.splitlines():
            stripped = line.strip()
            lower = stripped.lower()
            if lower.startswith("policy oid:"):
                details["policy"] = stripped.split(":", 1)[1].strip()
            elif lower.startswith("hash algorithm:"):
                details["hashAlgorithm"] = stripped.split(":", 1)[1].strip()
            elif lower.startswith("serial number:"):
                details["serial"] = stripped.split(":", 1)[1].strip()
            elif lower.startswith("time stamp:"):
                details["time"] = stripped.split(":", 1)[1].strip()
            elif lower.startswith("tsa:"):
                details["tsa"] = stripped.split(":", 1)[1].strip()
        return details

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        # Keep logs concise in containers
        return

    def _json_error(self, message: str, status: int = 400) -> None:
        body = json.dumps({"error": message}).encode("utf-8")
        self._write_response(status, body, "application/json")


def run() -> None:
    httpd = HTTPServer(("0.0.0.0", SERVER_PORT), TSARequestHandler)
    print(f"TSA Web UI pornit pe 0.0.0.0:{SERVER_PORT}, endpoint TSA: {TSA_ENDPOINT}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    run()
