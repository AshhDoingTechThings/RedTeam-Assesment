# External Discovery (Black Box)

Portal card: **EXTERNAL BLACK BOX**: *Public Attack Surface Intelligence*.
Access: no ownership verification. Testing: passive and non-invasive.

External Discovery lets a user assess the public face of a web application or API they have not yet proven they own. Because nobody has verified ownership, the platform grants the narrowest scope it can and treats every result as an *indicator* until the owner authorizes validation.

## What it does

| Category | Tool | What it observes |
|---|---|---|
| `recon.discovery` | `rt-discovery` | Publicly linked routes and technologies. robots.txt is honoured, with at most 25 pages at depth 2 and no guessing of API-specification paths. |
| `web.headers` | `rt-web-config` | Security headers and cookie attributes on public responses |
| `public.dns` / `public.tls` / `public.ct` | `rt-public-intel` | DNS records, TLS configuration, certificate-transparency names |
| `public.js_assets` | `rt-public-intel` | Public JavaScript: library versions, credential-shaped strings (redacted), source-map references |
| `public.exposure_indicators` | `rt-public-intel` | Sensitive locations that are *advertised or linked*. They are recorded, never requested. |
| `intel.advisories` | `rt-public-intel` | Public advisories correlated with observed technology versions |

The set is `BLACK_BOX_CATEGORIES` / `BLACK_BOX_TOOLS` in `policy/modes.py`. Nothing outside it can be planned, signed or executed in this mode.

## What it never does

- **No authentication**: no test identities, credentials, sessions or integration secrets. `BLACK_BOX_FORBIDDEN_PARAMS` (`protected_url`, `login_url`, `canaries`, `identity_id`, `credentials`, `dsn` and others) is refused by the policy engine, by job signing and again by the scanner.
- **No intrusive or safe-active categories**: no approvals exist in this mode.
- **No sensitive-path probing**: the scope guard refuses `BLACK_BOX_EXCLUDED_PATHS` (`/.git`, `/.env`, `/admin`, backups, archives, key files and similar) whatever an engine, a crawled link or the planner asks for.
- **No private targets**: the host must resolve to public addresses only, re-checked on every request with the IP pinned. The one exception is the local lab, which is allowed only in `development` and `test` and only when it is listed explicitly in `RT_BLACK_BOX_LAB_CIDRS` (empty by default).
- **No WAF or rate-limit evasion, no exploitation, no data retrieval**.
- **No confirmed findings**: `apply_mode()` caps verification at `validated` and caps the exposure class. A Black Box result is never reported as exploited.

## Scope and limits

The server synthesizes the scope; the user cannot supply it. The snapshot is HMAC-signed under its own purpose, `black-box-scope-context`, so it can never be replayed as an authorization record. Its contents:

| Limit | Value |
|---|---|
| Hosts | Exactly the target host (and its explicit port) |
| Rate | 1 request/s, concurrency 1 |
| Request budget | 300 |
| Validity | 24 hours from launch |
| Launch limits | `RT_BLACK_BOX_DAILY_LIMIT_PER_ORG` (default 25 per organization per day) and `RT_BLACK_BOX_HOURLY_LIMIT_PER_TARGET` (default 3 per target per hour). Exceeding them returns HTTP 429 with `Retry-After`. |
| Asset types | `web_application`, `api` |

## Launching

The portal path is **New assessment → Start Black Box Assessment.** You pick or add a public target, review the fixed checks and limits, tick the acknowledgement and launch.

Over the API:

```http
POST /api/v1/orgs/{org}/assessments
{"assessment_mode": "external_black_box", "asset_id": "<uuid>", "acknowledge": true,
 "name": "Public surface", "categories": []}
```

An empty `categories` list means all Black Box categories. The request is refused (422) without `acknowledge: true`, with any knowledge mode other than `black_box`, with identities, or with a category outside the Black Box set. The `assessment:launch_black_box` permission is required.

## Report

The title is *"External Discovery (Black Box) Attack Surface Report"*. The sections are:

- assessment context
- public attack surface
- discovered assets and technologies
- public endpoints
- security-configuration findings
- exposure indicators
- confidence levels
- unverified observations
- recommended owner actions

The limitations section says plainly that results are passive indicators. Confirmed and suspected items are counted separately.

## Upgrading to authorized testing

To validate an indicator, the owner verifies the asset (HTTP file, DNS TXT or documented authorization), signs a scope policy and launches an **Authorized Adversarial** engagement ([AUTHORIZED_FULL_MODE.md](AUTHORIZED_FULL_MODE.md)). Black Box findings keep their own fingerprints, so they never overwrite or merge into authorized results.
