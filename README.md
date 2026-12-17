# Secure DevSecOps Pipeline | Incident Desk

**Application security · CI security gates · Authorization regression testing**

A functional local incident-management portal that uses secure design principles and automated regression checks to prevent security regressions before deployment. Analysts can create, list and update their own incidents; administrators can review all incidents and access restricted audit records.

[![Security regression gate](https://github.com/lolstershwjav/secure-devsecops-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/lolstershwjav/secure-devsecops-pipeline/actions/workflows/ci.yml)

## Verified results

| API and application security tests | Policy gate tests | Total |
|---:|---:|---:|
| 26 | 7 | 33 |

Six policy mutations are correctly rejected; the clean source produces zero findings under the limited local policy gate. These results are not proof of vulnerability-free software.

## Architecture

```mermaid
flowchart LR
  A[Browser UI] --> B[FastAPI]
  B --> C[Authentication + owner/admin authorization]
  C --> D[SQLite bound queries]
  C --> E[Restricted audit log]
  F[Commit / pull request] --> G[33 regression tests]
  G --> H[Local source and config policy gate]
  H --> I[Pass or block]
  F -. manual extended assessment .-> J[Bandit / pip-audit / Gitleaks / Trivy / ZAP]
```

## Run locally

Python 3.12 recommended. No default credentials. Create each lab account interactively.

```bash
git clone https://github.com/lolstershwjav/secure-devsecops-pipeline.git
cd secure-devsecops-pipeline
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m portal.cli analyst_a
python -m portal.cli admin --role admin
python -m uvicorn portal.app:from_env --factory --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and sign in with your locally created account. Create a fictional incident, then change its status. The data file stays local and ignored.

Run security verification:

```bash
python -m unittest discover -s tests -v
python -m security.gate
```

## Security engineering highlights

- Object-level access control: unauthorized cross-account reads and changes are denied.
- Password hashing with unique salt and PBKDF2-HMAC-SHA256.
- Expiring random sessions with hashed token storage and logout revocation.
- Parameterized SQL, strict validation, sanitized errors, and safe DOM text rendering.
- Login-failure throttling, restrictive response headers and admin-only audit records.
- Policy gate rejects selected risky Python, JS, credential patterns, dependency and Docker configurations.

[Threat model and assessment](docs/threat-model.md) · [Pipeline and external scanner plan](docs/pipeline.md) · [Local policy result](reports/policy-gate.json)

## Security testing scope

The application and test suite have run successfully in the local Python environment. The default CI pipeline exercises real HTTP requests through FastAPI TestClient and custom policy regression. The separate extended-security workflow is configured for optional third-party scans, but live Docker image, external vulnerability database, ZAP, and browser visual validation have not been performed locally. Dockerfile and scanner configs are provided for review. This is a local educational application, not a production deployment.

**Portfolio:** Abhijoy Sarkar · Cybersecurity and AI, Purdue University
