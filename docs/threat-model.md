# Threat model and security assessment

## Trust boundaries
Browser user → FastAPI request validation → authentication and authorization → SQLite persistence. The UI holds a short-lived bearer token only in page memory; no cookies or local storage. Database access is parameterized and tenant-like object access is enforced server-side. All admin actions require the admin role.

| Threat | Mitigation | Verification |
|---|---|---|
| Credential disclosure | Per-user random salt, PBKDF2-HMAC-SHA256, 600,000 iterations | Hash and unique salt tests |
| Unauthorized record access | Owner/admin checks and non-disclosing 404 | Cross-account read/update and list tests |
| SQL injection | Bound parameters, AST gate | Literal quote round-trip, dynamic SQL regression |
| DOM XSS | DOM textContent, CSP, no unsafe sinks | Source policy tests; not full browser XSS testing |
| Session abuse | Random opaque token, hash storage, expiry, explicit revocation | Expired/revoked/invalid token tests |
| Excessive guessing | Per-username rolling limit | Five failed attempts and 429 |
| Mass assignment | Strict Pydantic request schemas | Foreign owner field rejected |
| Sensitive validation errors | Sanitized request validation responses | Password not echoed |
| Deployment misconfiguration | Non-root Docker user, direct dependency pins | Policy rejection tests; image not built locally |

## Limitations
This is a local training application, not production-ready. Per-account rate limiting lacks distributed enforcement and can enable account denial-of-service; add upstream source throttling, global abuse controls and operational logging. Use HTTPS and reviewed reverse proxy, incremental session cleanup, restricted database permissions, backups, stronger operational audit protection, password resets and MFA before a production deployment. No HSTS on local HTTP. No multi-tenant organizational isolation guarantee. Pinned direct packages are not a full transitive cryptographic lock file. Actual external scanner outputs and browser UI interactions have not been locally verified. No intentionally vulnerable app or public vulnerable endpoint is deployed.

Reference: [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/).
