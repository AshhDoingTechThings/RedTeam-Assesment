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
