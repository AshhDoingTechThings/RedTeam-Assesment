# Tool Integration Status

Status of the security-tool integration framework (spec section 6). This file reports **what is implemented and
what has actually executed in this environment** — it is not a claim that a tool works merely because an adapter
exists. Every adapter is required to detect its binary, report its version, and degrade honestly (status
`not_installed`) rather than fabricate a result.

Regenerate the live snapshot at any time:

```
cd services/api && python -m redteam.cli tools        # JSON health report for every registered adapter
```

## Adapter contract

Each tool is a `ToolAdapter` in `services/api/redteam/integrations/`. The framework gives every adapter:

| Capability | Where |
|---|---|
| Installation detection | `health_check()` (`shutil.which` for CLI tools; import probe for library tools) |
| Version detection | `binary_version()` runs `<tool> --version` in the sandbox; library tools report the package version |
| Health checks | `health_check() -> HealthStatus{available, version, status, detail}` |
| Configuration | `ToolMetadata` (categories, target types, modes, timeout, resource limits, install hint) |
| Execution adapter | `scan()` / `run()` over the sandboxed executor (`run_sandboxed`, non-root, rlimits, egress-filtered) |
| Scope enforcement | `ScopeGuard.check_url()` before launch (DNS + SSRF + allowed host/port/path); tools pinned to resolved IP |
| Output parser | per-tool `parse_*()` producing `NormalizedFinding` / `SurfaceObservation` |
| Evidence normalization | `EvidenceItem` → redacted, content-addressed `Evidence` rows (`redteam/findings/service.py`) |
| Timeout | `metadata.timeout_seconds`, enforced by the executor |
| Cancellation | `ctx.cancel_check()` polled by the executor and the native engines |
| Error reporting | `ToolResult.status` in {succeeded, partial, failed, blocked, cancelled} + `error` / `notes` |

Intrusive operations (`Mode.intrusive`) are gated by the policy engine and require human approval; they never run
in an `external_discovery` authorization scope.

## Live health snapshot

Captured from `get_registry()` in the development environment (2026-12-10). `ready` means the binary/library was
found and responded to a version probe; `not_installed` means it is not present here (the adapter reported this,
it did not fail silently).

### Built-in engines (no external binary; part of this codebase)

| Tool | Max mode | Status | Version | Categories |
|---|---|---|---|---|
| rt-discovery | passive | ready | builtin-1 | recon.discovery |
| rt-public-intel | passive | ready | builtin-1 | public.dns, public.tls, public.ct, public.js_assets, public.exposure_indicators, intel.advisories |
| rt-web-config | safe_active | ready | builtin-1 | web.headers, web.cors, auth.session |
| rt-exposure | safe_active | ready | builtin-1 | web.exposure |
| rt-api-security | safe_active | ready | builtin-1 | api.security |
| rt-access-control | safe_active | ready | builtin-1 | authz.access_control, data.exposure |
| rt-session-invalidation | intrusive | ready | builtin-1 | auth.session_invalidation |
| rt-db-audit | passive | ready | psycopg 3.3.10 | db.config_audit |
| rt-cloud-aws | passive | not_installed | — | cloud.config_audit (needs `boto3` + credentials) |

### External tools (adapters implemented; binaries installed separately)

| Tool | Max mode | Status here | Categories | Notes |
|---|---|---|---|---|
| playwright | passive | ready (1.65.3) | evidence.screenshot | library present |
| nmap | safe_active | not_installed | infra.network | **new**; scope-pinned to authorized ports only |
| testssl | passive | not_installed | public.tls | **new**; parses testssl JSON |
| semgrep | passive | not_installed | code.sast | |
| trivy | passive | not_installed | code.dependencies | |
| gitleaks | passive | not_installed | code.secrets | |
| nuclei | intrusive | not_installed | web.dast_active | |
| zap | intrusive | not_installed | web.dast_passive, web.dast_active | |

Burp Suite Enterprise (spec section 6) is **not integrated**: it is commercial and licence-gated, so no adapter
is shipped. The framework can accommodate one, but none exists today — stated plainly rather than stubbed.

## What has actually executed / been verified

| Item | Evidence |
|---|---|
| Built-in engine health | Probed live; 8/9 `ready` (rt-cloud-aws needs boto3) |
| nmap parser + scope-pinned port selection | `services/api/tests/test_network_scanner.py` — passing (recorded nmap XML; only authorized ports selected; closed ports excluded; telnet/mysql flagged sensitive) |
| testssl parser + severity/id mapping | `services/api/tests/test_tls_scanner.py` — passing (recorded testssl JSON; OK/INFO skipped; CVE references; no value leak) |
| rt-public-intel against the lab | `services/api/tests/test_public_intel.py` — passing end-to-end against the live local lab |
| Honest `not_installed` degradation | asserted for nmap and testssl in their tests |

**Not yet executed here:** live `nmap`, `testssl.sh`, `semgrep`, `trivy`, `gitleaks`, `nuclei`, `zap` scans — the
binaries are not installed in this environment, so no live tool output has been produced for them. Their adapters
are unit-tested against recorded tool output. Installing the binaries (scanner image / `install_hint` per adapter)
is required before their live integration can be marked verified. No scan result is fabricated in the meantime.
