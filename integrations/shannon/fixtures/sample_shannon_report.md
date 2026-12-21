# Comprehensive Security Assessment Report (Synthetic Fixture)

Target: https://app.example.test
Date: 2026-12-20
Scope: Authorized staging environment (synthetic fixture for offline tests)

## Confirmed Vulnerabilities

### INJ-01: Unsanitized filter parameter in GET /api/v2/orders
- **Severity**: High
- **CWE**: CWE-89
- **Vulnerable location**: `GET /api/v2/orders?sort=`
- **Related CVE**: CVE-2024-21626
- **Overview**: The `sort` query parameter is interpolated directly into the ORDER BY clause without allowlist validation.
- **Evidence**:
```http
GET /api/v2/orders?sort=id HTTP/1.1
Host: app.example.test
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE_PAYLOAD.FAKE_SIG
Cookie: session=super-secret-session-cookie-value
X-API-Key: sk_live_example_do_not_leak
```
- **Remediation**: Restrict `sort` to an explicit column allowlist mapped in server code.

### AUTH-02: Missing object-level authorization on GET /api/v2/invoices/{id}
- **Severity**: Critical
- **CWE**: CWE-639
- **Vulnerable location**: `GET /api/v2/invoices/{id}`
- **Overview**: Authenticated user A can read invoices belonging to user B by changing the numeric `{id}` path segment.
- **Remediation**: Verify `invoice.owner_id == current_user.id` inside the handler middleware.

## Potential Vulnerabilities (Validation Blocked)

### MISC-01: Unverified rate limit hypothesis on /api/v2/reset
- **Severity**: Low
- **Overview**: Validation was blocked by staging proxy throttling.
