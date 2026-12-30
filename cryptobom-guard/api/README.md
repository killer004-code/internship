# API

Install dependencies and run from the repository root:

```powershell
pip install -r requirements.txt
uvicorn api.main:app --reload
```

Then open `http://127.0.0.1:8000/docs`.

Available routes include:

- `GET /health`
- `POST /v1/scans` for source scans
- `POST /v1/audits` for source, binary, deployment inventory, policy, and remediation output
- `POST /v1/tls/fingerprint` for an active TLS endpoint fingerprint
- `GET /v1/scans` and `GET /v1/scans/{scan_id}` for stored reports
- `GET /v1/scans/{scan_id}/summary` for a compact risk-analysis report

Example request:

```powershell
$body = @{ path = "examples"; asset = "payment-service" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/v1/scans -ContentType "application/json" -Body $body
```
