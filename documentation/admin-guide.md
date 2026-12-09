# Administrator guide

For organization owners and security administrators who run assessments with RED TEAM AI.

## Roles

| Role | Can |
|---|---|
| **owner** | Everything below, plus manage members and approve `private_network` integrations (`org:manage`) |
| **admin** | Scope policies, sign and revoke authorizations, approve intrusive tasks, manage test identities and integrations, read audit logs, manage monitoring |
| **analyst** | Register projects and assets, start ownership verification, register canaries, launch and cancel assessments, triage findings, manage remediation, generate reports, read evidence |
| **viewer** | Read projects, assets, assessments, findings and reports. **No evidence access.** |

Add members under **Organizations → Members** (`org:manage`). The person must already have an account.

## Account security

- Passwords need 12 to 256 characters, must mix at least three of lowercase, uppercase, digits and symbols, and must not contain the email name. They are stored as argon2id hashes.
- Accounts lock after `RT_LOGIN_MAX_FAILURES` failed logins (default 5) for `RT_LOGIN_LOCKOUT_MINUTES` (default 15). The lockout is audited.
- Enable **TOTP MFA** under **Platform Settings**. Owners and admins should always have it on.
- Sessions expire after `RT_SESSION_IDLE_MINUTES` of inactivity (default 60) or `RT_SESSION_TTL_MINUTES` in total (default 480). **Sign out** revokes the session on the server.

## Running an assessment

### 1. Register the target
**Projects → New project → Assets → Add asset.** Choose the type:
- `web_application`, `api`: the identifier is a URL
- `database`: link a `postgres_audit` integration
- `cloud_account`: link an `aws` integration
- `repository`: a path under the repositories mount, or an HTTPS git URL

Optional asset attributes guide specific tests:
- `protected_url`, `login_url`, `logout_url`: session tests
- `api_spec_paths`: where the OpenAPI document lives

### 2. Verify ownership
Open the asset and choose **Verify**:
- **DNS TXT**: publish `_redteam-verification.<host>` with the value shown, then click **Check**.
- **HTTP file**: serve the token at `https://<host>/.well-known/redteam-verification.txt`.
- **Documented authorization**: for assets you control without DNS or web access, such as a third-party-hosted app with a signed letter of authorization. Enter the document reference. A *different* admin must accept it (four-eyes). The owner can accept their own request.

No assessment can target an unverified asset.

### 3. Define scope
**Project → Scope → New scope policy**:
- environment
- assets
- allowed hosts, ports and path prefixes
- excluded paths (for example destructive admin routes)
- allowed test categories
- requests per second, concurrency, total request budget
- validity in days (at most 30)

To test private addresses (internal staging), the owner must first approve a `private_network` integration that lists the CIDRs. The policy can then enable private networking for those ranges only. Any internal range (including loopback) is reachable only when its CIDR is listed both in the approved integration and in the policy; signing the authorization fails otherwise. Cloud metadata addresses (such as `169.254.169.254`) are always blocked, whatever the configuration.

### 4. Sign the authorization
**Project → Scope → Authorize**. Write a statement of at least 40 characters: who authorized the test, what it covers, and the contract reference. Then confirm. The record is signed, snapshots the scope, and becomes immutable. It cannot be edited or deleted. It can be **revoked** once, which stops new tasks immediately.

### 5. Add test identities and canaries (recommended)
- **Identities** (Project → Identities) are accounts the customer created for testing, at roles such as anonymous, user, staff or admin. Supported auth types: bearer, cookie, custom header, basic.
  - Secrets are write-only and encrypted.
  - The AI never sees them.
  - Never enter production user credentials.
- **Canaries** (Project → Canaries) are synthetic records planted in the application, such as a note containing a unique marker. Each one has:
  - an owner identity
  - the expected access per identity (allow or deny)

  The platform proves a data exposure only when a canary marker reaches an identity that should be denied. This is how **confirmed** data exposure findings are produced without touching real data.

### 6. Launch
**Red Team Operations → New operation**. The wizard walks through:
1. target
2. authorization
3. categories (limited to those authorized)
4. identities
5. review

Categories are labelled `passive`, `safe active` or `intrusive`.

### 7. Approve intrusive tasks
Intrusive tasks, such as logout invalidation or active DAST, pause the assessment in `awaiting_approval`. An admin approves or rejects each one, with a comment, on the operation page. The decision is audited.

### 8. Monitor and stop
The operation page shows:
- the task board, with each agent's tool, mode, status, findings and requests used
- coverage
- live activity, built from the audit trail

**Emergency stop** cancels all running and queued tasks. Running tools stop at their next request or are killed.

## Reading results

**Verification levels**:

| Level | Meaning |
|---|---|
| Confirmed | Impact proven with evidence, for example a canary returned to an unauthorized identity, or a session usable after logout |
| Validated | Weakness reproduced by a controlled check, with evidence recorded |
| Suspected | Indicator from a check or external tool that was not reproduced. Validate manually. |
| Unverified | Check inconclusive. Treat the area as untested. |

**Coverage** lists each category as:
- *tested – findings*
- *tested – passed*
- *not tested*, with the reason (tool not installed, needs an identity, not authorized, cancelled)
- *failed*

*Not tested is never counted as passed*, either in the portal or in reports.

**Site-wide findings** (missing headers, CORS, cookie flags) appear once per origin, with the list of affected URLs.

**Triage**: set a finding to `in_remediation`, `accepted_risk` or `false_positive`, with a comment. **Fixed** can be set only by a retest that no longer reproduces the issue: run **Retest open findings** on the operation page.

**Evidence** (Evidence Centre or the finding page) is shown as redacted text. **Verify integrity** recomputes its SHA-256. Every view is audited.

## Reports

Generate PDF, HTML or JSON from the operation page. Each report includes:

1. Cover (organization, project, assessment, status, dates, CONFIDENTIAL classification)
2. Executive summary (deterministic; an AI narrative, if enabled, is labelled advisory)
3. Assessment scope
4. Authorization details (signed record, validity, responsible person)
5. Application architecture (observed routes, API operations, forms, technologies)
6. Asset inventory
7. Testing methodology (OWASP WSTG, ASVS, API Top 10, CVSS v3.1; every task with its tool, mode and status; verification level definitions)
8. Authentication assessment
9. Authorization assessment
10. API security assessment
11. Database security assessment
12. Data exposure assessment
13. Infrastructure assessment
14. Vulnerability register
15. Verified evidence (per finding: evidence references, reproduction steps, affected URLs)
16. Risk analysis
17. Remediation recommendations
18. Retest results
19. Limitations, including the coverage table
20. Final security posture

Sections 8 to 13 each list their categories as tested with findings, tested and passed, or **not tested** with the reason. A domain outside the assessment's scope says *"Not in scope of this assessment - untested"*, never "passed".

Downloads are audited, and the report's SHA-256 is in the `X-Report-SHA256` header and on the Reports page.

## Continuous monitoring

**Continuous Monitoring → New schedule**: choose an authorization, the categories and an interval (1 hour to 30 days). The scheduler checks every 5 minutes and launches due runs. A run stops being scheduled once its authorization expires or is revoked. Renew the authorization to continue.

## Audit

**Audit Logs** lists every security-relevant action:
- logins and lockouts
- verifications
- scope and authorization changes
- launches, approvals and cancellations
- evidence views and report downloads
- triage
- rejected AI output (`llm.output_rejected`)

**Verify chain** recomputes the organization's hash chain. Any edit or deletion breaks it, and the database also blocks both.

## AI configuration

AI is off by default (`RT_LLM_PROVIDER=none`). Planning and summaries are then fully deterministic.

With `RT_LLM_PROVIDER=anthropic` (model `RT_LLM_MODEL`; credentials from `ANTHROPIC_API_KEY` or an `ant auth login` profile):
- The Chief agent may reorder or drop planned tasks and explain why. It cannot add tools, targets or categories.
- An advisory narrative is attached to the executive summary.
- Target excerpts are redacted and fenced as untrusted data before they are sent. The model never receives credentials. Output containing anything credential-like is discarded and audited.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Category shows *not tested: tool unavailable* | Install or configure the tool (see [integrations.md](integrations.md)), then retest |
| *not tested: requires identity* | Add a test identity and select it at launch |
| Assessment stuck in `awaiting_approval` | An intrusive task is waiting; approve or reject it on the operation page |
| Request blocked: *private address* | Target resolves to an internal range; it needs an owner-approved `private_network` integration and a scope policy that includes the CIDR |
| 429 from target, assessment slow | The rate controller is backing off as the target asked. Raise limits only with the target owner's agreement. |
| Verification fails | Check the DNS TXT name and value, or that the HTTP file is reachable over the public internet without redirects off-host |
