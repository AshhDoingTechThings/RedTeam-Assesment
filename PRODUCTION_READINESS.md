# Production Readiness: Engagement Model, Agents, Evidence and Attack Paths

**Status on 2026-12-10:** implemented and verified locally against the lab. **Not production-verified.**

This document covers the two-axis engagement model, the agent registry, evidence tiers, the attack-path engine and the operator console. The platform-wide hardening sprint (key rotation, backups, containers, CI) is tracked separately and is still in progress.

Every claim below is one of four things, kept apart on purpose:

- **Implemented**: the code exists.
- **Executed**: it actually ran here.
- **Verified**: a passing test or an observed live result proves it.
- **Incomplete**: what is still missing.

## Status matrix

| Capability | Implemented | Executed | Verified | Notes |
|---|---|---|---|---|
| Two axes (authorization × knowledge), persisted, immutable | ✅ | ✅ | ✅ tests + live | Migrations 0005/0006 applied to the dev DB with existing data (backup taken first) |
| External Discovery (Black Box) end to end | ✅ | ✅ lab | ✅ 12 mode tests + live run | Public-only targets; the lab is allowed only through an explicit dev/test CIDR setting |
| Authorized Adversarial, Black/Grey/White Box | ✅ | ✅ lab (Black, Grey) | ✅ tests; Grey live | White Box ran in tests with recorded tool output. Code, DB and cloud tools have not run live here (see below). |
| Knowledge bound into signed jobs and re-checked by the scanner | ✅ | ✅ | ✅ | Refused before unsealing credentials |
| Chief agent + 15 specialists with tool registries and permission policies | ✅ | ✅ | ✅ | Unknown agents and out-of-registry proposals refused, with no bypass |
| Evidence engine, 5 tiers | ✅ (fork) | ✅ | ✅ `test_evidence.py` | Read-side tiering; confirmation needs stored, reproduced evidence |
| Attack-path engine (verified vs hypothetical, evidence-only risk) | ✅ | ✅ lab | ✅ test + live | Chain links are labelled *inferred*; hardening gaps are never chained |
| Operator console and emergency stop | ✅ | ✅ | ✅ test + live | Org-wide cancel-all audited; permission enforced server-side |
| Mode-aware reports (HTML/PDF/JSON) | ✅ | ✅ | ✅ | Separate Black Box title and sections; suspected vs confirmed |
| Portal: mode cards, External Discovery flow, knowledge step, badges, console, attack paths, agent permissions | ✅ | ✅ production build | ✅ Playwright, 0 errors | Launched External Discovery from the UI against the lab |
| Typed adapters: nmap, testssl (fork) | ✅ | ❌ binaries absent | ✅ against recorded output | See [TOOL_INTEGRATION_STATUS.md](TOOL_INTEGRATION_STATUS.md) |
| semgrep, trivy, gitleaks, nuclei, zap live scans | ✅ adapters | ❌ | parsers only | Binaries not installed in this environment |
| Burp Suite Enterprise | ❌ | — | — | Commercial and licence-gated; not integrated |
| Live LLM planning | ✅ provider interface | ❌ | scripted model only | "Skip live AI tests" was decided for this sprint |

## Verified results

- Backend: **153 tests passed**, ruff clean. See [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).
- The 12 mode tests and 7 engagement tests: [MODE_SECURITY_TEST_REPORT.md](MODE_SECURITY_TEST_REPORT.md).
- Live lab, through the portal origin:
  - **Grey Box authorized run**: 16 findings, 35 attack paths (30 verified, 5 hypothetical), verified risk 7.73.
  - **External Discovery run**: 11 findings, none confirmed, 21 of 300 requests.
  - **Emergency stop**: cancelled a running engagement.
  - **Audit chain**: valid.

## Incomplete before production

1. **Containers and CI.** These flows have not run in container images (hardening Phase 5) or in GitHub Actions (Phase 9).
2. **Distributed execution of the mode flows.** The live runs used `RT_EXECUTION_MODE=inline`. Celery/Redis workers are covered by `test_distributed.py`, but the mode-specific flows have not been exercised end to end on separate scanner hosts.
3. **External tool binaries.** Install nmap, testssl.sh, semgrep, trivy, gitleaks, nuclei and ZAP in the scanner image, then run each against the lab before marking it verified.
4. **Key rotation and encrypted backup/restore** (Phase 4) for the HMAC scope keys, Ed25519 job keys and vault keys.
5. **Black Box public-target operation.** Real public-internet External Discovery has deliberately not been run. Before enabling it in staging:
   - confirm the DNS/CT/intel providers and their terms of use;
   - confirm the egress IP and the abuse-contact process;
   - confirm that the default launch limits (25 per org per day, 3 per target per hour) suit your customers.
6. **Live LLM review.** When a provider is enabled, run the prompt-injection suite against it and review planner prompts. Nothing in the enforcement path depends on the model.
7. **Operator console scale.** It polls every 4 s and lists up to 50 active engagements. Server-sent events and pagination are needed for large tenants.
8. **Attack-path heuristics.** Enabler and impact pairing is rule-based on finding types. It is honest (links are labelled inferred and never add risk), but it is not exploit-chain proof. Review the enabler set with your security team.

## Operational settings introduced

| Setting | Default | Purpose |
|---|---|---|
| `RT_BLACK_BOX_DAILY_LIMIT_PER_ORG` | 25 | External Discovery launches per organization per 24 h |
| `RT_BLACK_BOX_HOURLY_LIMIT_PER_TARGET` | 3 | External Discovery launches per target host per hour |
| `RT_BLACK_BOX_LAB_CIDRS` | `[]` | **Development/test only.** Lets External Discovery reach a local lab; ignored in staging and production |

New permissions: `assessment:launch_black_box` and `operator:emergency_stop`, both granted to analyst and above.
