# Security Audit & Hardening Notes (`aleksandrpak/ibeam`)

Audited upstream commit: `Voyz/ibeam@eb20dfc634f3911946258f0183dd461982e81eff`

## Upstream Audit Outcome
- **Backdoors / Exfiltration:** None found in upstream `ibeam/` runtime modules or bundled `copy_cache/clientportal.gw/` binaries; every JAR, `bin/run.sh`, and `vertx.jks` matched IBKR's official `clientportal.gw.zip` (`SHA-256: 2f2d380b2f9424520ff5f9c11fe45e82ef39459329ac056258a3274bea6f76f9`) byte-for-byte.
- **Why this fork exists:** Remove unused risky surfaces (`GOOGLE_MSG`, `EXTERNAL_REQUEST`, `PYOTP`, `CUSTOM_HANDLER`, GCP Secret Manager, bundled JARs) and fix critical/high security & operational issues before handling live (`U...`) or paper (`DU...`) IBKR sessions.

## Hardening Changes Applied
1. **Verified IBKR Gateway Provenance:** `Dockerfile` downloads `clientportal.gw.zip` from IBKR over HTTPS, verifies exact SHA-256 checksum, and removes `demo.zip`, `webapps/demo/`, `vertx.jks`, and default `conf*.yaml`.
2. **Loopback Read-Only Health Server (`ibeam/src/health_server.py`):** Removed `/activate` and `/deactivate`; binds `ThreadingHTTPServer` to `127.0.0.1` with per-request socket timeouts serving strictly `GET /livez` and `GET /readyz`.
3. **End-to-End TLS Verification & Chromium SPKI Pinning (`inputs_handler.py`, `http_handler.py`, `driver.py`):** Removed `ssl.CERT_NONE` fallback and blanket `--ignore-certificate-errors`. Generates an ephemeral RSA-2048 keystore per boot (or uses mounted `cacert.jks` + `cacert.pem`), enforces `TLSv1.2+` + `CERT_REQUIRED` + `check_hostname=True`, and pins Chromium via `--ignore-certificate-errors-spki-list`.
4. **Secret Isolation & Redaction (`secrets_handler.py`, `process_handler.py`, `driver.py`, `logs.py`, `login_handler.py`, `http_handler.py`):** Defaults to `IBEAM_SECRETS_SOURCE=fs`; passes sanitized minimal env (`PATH`, `JAVA_HOME`, `HOME`, `LANG`, `TMPDIR`) to Java, ChromeDriver, and Chromium; disables `HttpMessageLogger`, Gateway `DEBUG` disk logs, screenshot dumps, `session_id` logs, and `LOG_TO_FILE=True`.
5. **Mode Isolation & Lockout Protection (`login_handler.py`, `strategy_handler.py`, `gateway_client.py`):** Removed silent Live->Paper fallback; checks authenticated `/v1/api/iserver/accounts` against `IBEAM_EXPECTED_ACCOUNT_PREFIX` (`DU` vs `U`) and shuts down immediately on mismatch; fixes `step_error` lockout counter and exits cleanly when `MAX_FAILED_AUTH` triggers.
6. **Least-Privilege Container (`Dockerfile`):** Multi-stage build running as UID/GID `10001` with `/opt/venv`, `/srv/ibeam`, and `/srv/clientportal.gw` read-only (`root`-owned) and compatible with `read_only: true` + `cap_drop: [ALL]`.

## Sync Policy
Before cherry-picking or merging any upstream `Voyz/ibeam` commit: inspect every changed line, keep removed attack surfaces deleted, re-verify `clientportal.gw.zip` SHA-256, and re-run the `read_only` Docker smoke test and unit suite.
