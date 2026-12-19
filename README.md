# Zero-Touch IAM

A self-hosted, **single-tenant** Identity & Access Management platform whose core promise is
**zero-touch identity lifecycle**: provisioning, access changes, and deprovisioning happen
automatically from events (HR hire/fire, role change, SSO login) — no manual admin work.

Shipped as a downloadable OCI image that runs with one command and **auto-initializes a working
baseline on first boot** (bootstrap admin, default policies, working SSO).

> **Status:** Phase 1 complete — directory (users, roles, groups), a jCasbin authorization policy,
> a tamper-evident audit trail, an HRIS joiner-mover-leaver engine with a scripted demo, inbound
> SCIM 2.0, OIDC login with JIT provisioning, TOTP second factor, an OIDC provider for downstream
> apps, a Spring Modulith transactional outbox feeding signed, retried webhook deliveries, an admin
> console at `/console`, and a self-service user portal at `/portal`. Next: Phase 2 governance
> (access requests and approvals, certifications, SoD). Full feature catalog and roadmap in
> [`PLAN.md`](PLAN.md).

## Quick start

### Single container (demo profile — embedded H2, zero deps)

```bash
docker pull ghcr.io/vivek-alt/zero-touch-iam:latest
docker run -p 8080:8080 ghcr.io/vivek-alt/zero-touch-iam:latest
```

Open http://localhost:8080 and sign in. Default bootstrap admin: `admin` / `admin123`
(change via `ZT_IAM_ADMIN_PASSWORD`).

### Docker Compose (prod profile — PostgreSQL)

```bash
cp .env.example .env   # then edit .env
docker compose up -d
```

## Endpoints

| Path | Auth | Description |
|---|---|---|
| `GET /actuator/health` | none | Liveness + readiness |
| `GET /actuator/metrics` | any user | Micrometer metrics |
| `GET /login` | none | Sign-in page (renders signed-out, bad-credentials and MFA-lockout states) |
| `GET /` | browser login | Redirects to `/portal` |
| `GET /portal` | browser login | Self-service portal (profile, password, MFA, session, activity) |
| `GET /console` | browser login | Admin console (Users, Roles & groups, Audit, Policy, Lifecycle demo, Webhooks) |
| `GET /logout` | browser login | Sign out |
| `GET /api/me` | any user | Current user + granted authorities |
| `GET /api/me/profile` | any user | Own profile (contact fields, department, roles, enabled state) |
| `PATCH /api/me/profile` | any user | Edit own display name and email (other fields ignored) |
| `POST /api/me/password` | any user | Change own password: current password required, min 12 chars |
| `GET /api/me/activity` | any user | Audit events where the caller is actor or target (`limit`) |
| `GET /api/me/session` | any user | Current session fingerprint, timestamps and authorities |
| `GET /api/admin/users` | `ADMIN` | List users (`page`, `size`, `q`) |
| `GET /api/admin/users/{id}` | `ADMIN` | Get user |
| `POST /api/admin/users` | `ADMIN` | Create user (default role `USER`) |
| `PATCH /api/admin/users/{id}` | `ADMIN` | Update profile, password, or `enabled` (soft deprovision) |
| `PUT /api/admin/users/{id}/roles` | `ADMIN` | Replace role assignments |
| `DELETE /api/admin/users/{id}` | `ADMIN` | Hard delete |
| `GET /api/admin/roles` | `ADMIN` | List roles |
| `POST /api/admin/roles` | `ADMIN` | Create role |
| `GET /api/admin/groups` | `ADMIN` | List groups with members |
| `POST /api/admin/groups` | `ADMIN` | Create group |
| `PUT /api/admin/groups/{groupId}/members/{userId}` | `ADMIN` | Add member |
| `DELETE /api/admin/groups/{groupId}/members/{userId}` | `ADMIN` | Remove member |
| `GET /api/audit` | `ADMIN` | Audit events, newest first (`page`, `size`, `action`) |
| `GET /api/audit/verify` | policy | Recompute the hash chain and report the first broken sequence |
| `GET /api/admin/policies` | policy (`ADMIN`) | Loaded Casbin model and rules |
| `POST /api/admin/lifecycle/sync` | policy (`ADMIN`) | Replay the HRIS feed (idempotent) |
| `POST /api/admin/lifecycle/demo` | policy (`ADMIN`) | Paced joiner → mover → leaver run (`stepDelayMs`, 0–5000) |
| `GET /api/admin/webhooks` | policy (`ADMIN`) | List webhook subscriptions (signing secret never returned) |
| `POST /api/admin/webhooks` | policy (`ADMIN`) | Subscribe an endpoint; the signing secret is in this response only |
| `DELETE /api/admin/webhooks/{id}` | policy (`ADMIN`) | Remove a subscription and its delivery log |
| `POST /api/admin/webhooks/{id}/test` | policy (`ADMIN`) | Queue a `webhook.test` ping |
| `GET /api/admin/webhooks/{id}/deliveries` | policy (`ADMIN`) | Delivery log (`status`, `attempts`, last HTTP code/error) |
| `POST /api/admin/webhooks/{id}/deliveries/{deliveryId}/retry` | policy (`ADMIN`) | Re-queue a delivered/failed delivery |
| `GET /scim/v2/ServiceProviderConfig` | SCIM token | Advertised SCIM capabilities |
| `GET /scim/v2/Schemas`, `/ResourceTypes` | SCIM token | Schema and resource-type discovery |
| `GET/POST /scim/v2/Users` | SCIM token | List (`filter`, `startIndex`, `count`) or create users |
| `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}` | SCIM token | Read, replace, patch (incl. `active:false`), delete |
| `GET/POST /scim/v2/Groups` | SCIM token | List or create groups |
| `GET/PATCH /scim/v2/Groups/{id}` | SCIM token | Read or change group membership |
| `GET /oauth2/authorization/{id}` | none | Start federated SSO login (when an OIDC client is configured) |
| `GET /login/mfa` | none | Second-factor challenge page (requires a pending password step) |
| `POST /login/mfa` | pending login | Verify the TOTP code and complete the session |
| `GET /api/me/mfa` | any user | TOTP enrolment status |
| `POST /api/me/mfa/totp` | any user | Start (or restart) enrolment; returns secret + `otpauth://` URI |
| `POST /api/me/mfa/totp/confirm` | any user | Confirm enrolment with a current code |
| `DELETE /api/me/mfa/totp` | any user | Remove the factor (requires a current code) |
| `POST /api/admin/users/{id}/mfa/reset` | `ADMIN` | Clear a lost factor; audited |
| `GET /.well-known/openid-configuration` | none | OIDC discovery (issuer, endpoints, PKCE) |
| `GET /oauth2/jwks` | none | Public signing keys |
| `GET /oauth2/authorize` | browser login | Authorization endpoint (PKCE required) |
| `POST /oauth2/token` | client | Token endpoint (code + refresh) |
| `GET /userinfo` | bearer token | OIDC userinfo (`sub`, `roles`, `preferred_username`) |

Authenticate with HTTP Basic (`curl -u admin:admin123 …`) or the form login. Unauthenticated API
calls return `401`; insufficient roles return `403`; errors use RFC 9457 `application/problem+json`.
CSRF protection applies to browser flows but is skipped under `/api/**`, since API clients
authenticate per request rather than with session cookies.

## Authorization model

Access is decided by a jCasbin policy (`policy/model.conf` + `policy/policy.csv`), not by role
matchers in code. Every `/api/**` request becomes a `(subject, path, method)` question:

- the subjects are each directory role the principal holds, plus the implicit `AUTHENTICATED`
  subject, so self-service endpoints do not depend on business roles;
- the policy is one path regex and HTTP method per role, and **deny is the default** — a new endpoint
  is unreachable until a rule grants it;
- roles are directory records, so authorities come from the database while what those roles may do
  lives in reviewed, versioned policy files;
- `GET /api/admin/policies` shows exactly what the running instance enforces.

```
# policy/policy.csv
p, AUTHENTICATED, ^/api/me(/.*)?$, *
p, ADMIN, ^/api/admin(/.*)?$, *
p, ADMIN, ^/api/audit(/.*)?$, *
```

Point `ZT_IAM_POLICY_FILE` at a mounted CSV to change policy without rebuilding the image (changes
apply on restart). The matcher is also the seam for ABAC: add request or subject attributes
(department, resource owner) and match on them in `model.conf`.

## Audit trail

Every directory mutation writes an append-only record in the same transaction: actor, action,
target, outcome, details. Each record stores the previous record's hash and its own SHA-256 hash,
so editing, inserting, or deleting history is detectable. `GET /api/audit/verify` recomputes the
chain from the stored columns (bypassing the JPA cache) and reports the first broken sequence.
The `audit_events` table is only ever appended to — the repository exposes no update or delete.

## Zero-touch lifecycle

`POST /api/admin/lifecycle/sync` replays the bundled HRIS feed
(`src/main/resources/demo/hr-events.csv`) through the lifecycle engine:

| HR event | Automatic effect |
|---|---|
| `HIRE` | Account created, department recorded, birthright roles granted, audited as `HR_HIRE` |
| `MOVE` | Department updated, entitlements recomputed from birthright (stale roles removed), audited as `HR_MOVE` |
| `TERMINATION` | Account disabled immediately, all roles revoked, audited as `HR_TERMINATION` |

Application is idempotent — `employeeNumber` is the key, so replaying a feed reports every event as
`skipped` instead of duplicating accounts. Applied changes publish a `UserLifecycleEvent` that the
audit listener records in the same transaction; that is the seam where webhooks, outbound SCIM
provisioning and reconciliation will attach.

### Scripted demo (unattended)

`POST /api/admin/lifecycle/demo?stepDelayMs=1200` replays the bundled feed one event at a time,
each in its own transaction, pausing so an observer can watch hires appear, a mover change
department (stale roles removed), and a leaver being disabled and stripped of roles. The two demo
employees (`priya.sharma`, `arjun.rao`) are removed first so the run is repeatable, but only when
the account matches both employee number and username — a colleague who happens to share an
employee number is left untouched and reported as `skipped`.

```bash
scripts/lifecycle-demo.sh 1200     # curl wrapper; prints the timeline JSON and the audit chain check
```

In the console, the **Lifecycle demo** tab runs the same endpoint and renders the timeline; refresh
the Users or Audit tab mid-run to see the changes land.

Birthright access is configuration rather than code:

```yaml
zt-iam:
  birthright:
    Engineering: [USER, ENGINEERING]
    default: [USER]
```

Roles referenced here are seeded on boot, and HR-provisioned accounts receive a random secret (no
human knows it), so activation goes through account recovery.

## Outbound webhooks (transactional outbox)

Every applied lifecycle change (`user.hired`, `user.moved`, `user.terminated`) is delivered to
subscribed endpoints. Two outboxes make this reliable without a broker:

1. **Event publication (Spring Modulith).** Publishing `UserLifecycleEvent` inside the lifecycle
   transaction writes an `event_publication` row for the webhook fan-out listener in that same
   transaction; the row is marked complete once the fan-out transaction commits. A crash in
   between leaves an outstanding publication to resubmit instead of a silently dropped event.
2. **Delivery outbox (`webhook_delivery`).** The after-commit listener inserts one `PENDING` row
   per matching subscription. A background dispatcher (`zt-iam.webhooks.dispatch-interval`, 5s by
   default) POSTs due rows and records attempts, the last HTTP status/error and the next attempt
   time. Non-2xx responses, timeouts and connection errors are retried with exponential backoff
   (`retry-base` × 2ⁿ, capped at `retry-cap`) up to `max-attempts`, then marked `FAILED`; an admin
   can re-queue a finished delivery with `POST …/deliveries/{deliveryId}/retry`.

```bash
# Subscribe (events omitted or "*" = every event); copy the secret now, it is never shown again
curl -u admin:admin123 -H 'Content-Type: application/json' \
  -d '{"url":"https://siem.example.com/hooks/ztiam","description":"SIEM ingest","events":"user.hired,user.terminated"}' \
  http://localhost:8080/api/admin/webhooks
# → 201 {"subscription":{...},"secret":"whsec_…"}
```

Each delivery is a JSON `POST`:

```json
{"id":"…","type":"user.moved","occurredAt":"2026-01-01T10:00:00Z",
 "data":{"username":"priya.sharma","action":"HR_MOVE",
         "details":{"employeeNumber":"E1001","fromDepartment":"Engineering","toDepartment":"Platform","rolesBefore":["USER","ENGINEERING"],"rolesAfter":["USER","PLATFORM"]}}}
```

Headers: `X-ZTiam-Event`, `X-ZTiam-Delivery` (delivery id — idempotency key), `X-ZTiam-Timestamp`
(epoch seconds) and `X-ZTiam-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + raw
body)>`; reject stale timestamps to block replays. Signing secrets are generated server-side
(`whsec_…`), stored AES-256-GCM encrypted under `ZT_IAM_WEBHOOKS_ENCRYPTION_KEY`, and never appear
in list responses or audit details.

The **Webhooks** tab of the console lists subscriptions, creates them (showing the secret once),
queues test pings and shows the delivery log with a retry action.

## SCIM 2.0 provisioning (inbound)

Identity providers provision into Zero-Touch IAM over SCIM 2.0 (RFC 7643/7644). Everything lives
under `/scim/v2` and accepts **only** the configured bearer token — an admin password or browser
session cannot reach it, and `admin`/`admin123` over Basic auth returns `401` there.

```bash
export ZT_IAM_SCIM_TOKEN=$(openssl rand -hex 32)   # unset ⇒ a random token is generated and logged at boot

curl -s http://localhost:8080/scim/v2/Users \
  -H "Authorization: Bearer $ZT_IAM_SCIM_TOKEN"

curl -s http://localhost:8080/scim/v2/Users \
  -H "Authorization: Bearer $ZT_IAM_SCIM_TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User",
                  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
       "userName":"ada",
       "displayName":"Ada Lovelace",
       "emails":[{"value":"ada@example.com","primary":true}],
       "externalId":"E-42",
       "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering"}}'
```

| Capability | Behaviour |
|---|---|
| Resources | `Users`, `Groups`, plus `ServiceProviderConfig`, `Schemas`, `ResourceTypes` |
| Filtering | `eq ne co sw ew gt ge lt le pr`, combined with `and` / `or`; anything else → `400 invalidFilter` |
| PATCH | `add` / `replace` / `remove`, with or without `path`, including `members[value eq "<id>"]` |
| `active:false` | Soft deprovision: the account is disabled immediately, audited as `USER_DISABLE` |
| `DELETE` | Hard delete of the directory record |
| Concurrency | Every resource carries a strong `ETag`; a stale `If-Match` returns `412` |
| Enterprise User | `externalId` ≡ `employeeNumber`, plus `department` (drives birthright access) |
| Audit | Every SCIM write is attributed to actor `scim` in the same hash-chained trail |
| Errors | SCIM error envelope (`urn:ietf:params:scim:api:messages:2.0:Error`) with `scimType` |

Accounts created by an IdP receive a random local password, so users activate through account
recovery rather than a credential the IdP never sees.

Deliberate limits in this phase: `userName` and group `displayName` are immutable (they are the
stable directory keys), `/Bulk` is not implemented, sorting is not advertised, and filters are
evaluated in memory — appropriate for a single-tenant directory, with pushdown deferred until the
directory outgrows it.

## Federated SSO login + JIT provisioning

Configure one or more OIDC registrations and the login page offers the provider; the first successful
login provisions the directory account from the assertion, and every later login reconciles it. That
makes SSO the third zero-touch trigger alongside HRIS events and SCIM.

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          okta:
            client-id: ${OIDC_CLIENT_ID}
            client-secret: ${OIDC_CLIENT_SECRET}
            scope: openid,email,profile,groups
            authorization-grant-type: authorization_code
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
        provider:
          okta:
            issuer-uri: https://example.okta.com

zt-iam:
  federation:
    group-role-mappings:          # IdP group → directory role
      eng-platform: PLATFORM
      finance-team: FINANCE
```

| Behaviour | Detail |
|---|---|
| First login | Account created (username from `preferred_username`, else the email local part) with a random local password; audited `SSO_JIT_PROVISION` |
| Existing email | Linked to the existing account when the IdP marks the email verified (`SSO_LINK`); never duplicated |
| Later logins | `department`, `displayName`, `employeeNumber` reconciled from claims; audited `SSO_LOGIN` |
| Roles | birthright roles for the department + mapped groups + `default-role`; roles JIT granted last time are swapped out, roles an administrator granted by hand are kept |
| Disabled account | Login refused even though the IdP authenticated the user — the directory wins |
| Unverified email | Refused before any account is created (`require-verified-email`) |
| Audit actor | `sso:<registrationId>` in the same hash-chained trail |

Claims are read from the ID token and userinfo, with `groups-claim`, `department-claim` and
`employee-number-claim` configurable for IdPs that name them differently. `/api/me` reports the
directory username, and sessions carry local authorities rather than IdP-supplied ones, so a role
change (or a disable) takes effect at the next login without touching the IdP.

## Two-factor authentication (TOTP)

Enrolment is self-service and optional per account. Once confirmed, the password step alone no longer
creates a session: it parks the authentication and requires a code from an authenticator app.

```bash
# 1. start enrolment (authenticated session) — scan the otpauth URI or enter the secret
curl -sb cookies -X POST http://localhost:8080/api/me/mfa/totp
# {"secret":"...","otpauthUri":"otpauth://totp/Zero-Touch%20IAM:ada?secret=...&issuer=..."}

# 2. confirm with the current code
curl -sb cookies -H 'Content-Type: application/json' \
  -d '{"code":"123456"}' http://localhost:8080/api/me/mfa/totp/confirm
```

| Behaviour | Detail |
|---|---|
| Gate | `POST /login` → `302 /login/mfa` while a confirmed factor exists; nothing is authorised until the code verifies |
| Replay | An accepted code's time step is stored, so the same code can never be used twice |
| Drift | Codes are accepted within ±1 time step (configurable) |
| Basic auth | Rejected with `401` for accounts with a confirmed factor — the password alone cannot bypass MFA |
| Removal | Requires a current code; an administrator can clear a lost factor via `/api/admin/users/{id}/mfa/reset` |
| Attempts | 5 bad codes discard the pending login (the password must be re-entered) |
| Secrets at rest | AES-256-GCM via `ZT_IAM_MFA_ENCRYPTION_KEY`; an unset key uses a built-in demo key and logs a warning |
| Audit | `MFA_TOTP_ENROLLED`, `MFA_TOTP_VERIFIED`, `MFA_TOTP_FAILED`, `MFA_TOTP_REMOVED`, `MFA_RESET` in the hash chain |

The algorithm is RFC 6238 over HMAC-SHA1 (RFC 4226) with RFC 4648 base32, implemented in
`mfa/Totp.java` and pinned by the RFC's test vectors. The previously planned
`dev.samstevens.totp` artifact has had no release since 2020 and pulls a QR-code stack this server
does not need.

## SSO provider (OIDC)

Downstream applications sign users in through Zero-Touch IAM, so the directory and its roles are the
single source of truth for every app, and an app that redirects here gets the password + TOTP flow
for free.

```yaml
spring:
  security:
    oauth2:
      authorizationserver:
        issuer: https://iam.example.com
        client:
          my-portal:
            registration:
              client-id: my-portal
              client-authentication-methods: none        # public client, PKCE required
              authorization-grant-types: authorization_code,refresh_token
              redirect-uris: https://portal.example.com/login/oauth2/code/ztiam
              scopes: openid,profile,email
            require-authorization-consent: false
            require-proof-key: true
```

| Behaviour | Detail |
|---|---|
| Discovery | `/.well-known/openid-configuration` advertises the issuer, endpoints and `S256` PKCE |
| Login | The authorization endpoint reuses the form + TOTP chain; an unauthenticated request is parked and resumed after login |
| Tokens | RS256 JWTs from a boot-generated RSA key; ID and access tokens carry `roles` (directory role names) and `preferred_username` |
| Userinfo | `GET /userinfo` returns `sub`, `preferred_username` and `roles` |
| Seeded client | `ztiam-console` (public, PKCE, no consent screen) so a fresh container has a working client |
| State | Registered clients, authorizations and refresh tokens are in memory, so a restart signs everyone out |

Keys, clients and authorizations are in memory in this phase: fine for a single container, and the
seam where a JDBC-backed `OAuth2AuthorizationService` will attach when multi-instance deployments
matter.

## User portal (self-service)

After sign-in every user lands on `/portal` — the same server-rendered static-page model as the
console, driven entirely by the `/api/me/**` endpoints (any role: the policy grants them to the
implicit `AUTHENTICATED` subject). Administrators get an **Admin console** link in the header that
leads to `/console`.

| Card | What it does |
|---|---|
| Profile | Shows username, employee number, department, roles and enabled state; lets the user edit their own display name and email (`PATCH /api/me/profile`, audit `PROFILE_UPDATE`). Roles, department, employee number and enabled state are ignored if sent. |
| Password | Changes the account password (`POST /api/me/password`): the current password is verified first, the new one needs 12+ characters and must differ, stored with Argon2id, audited `PASSWORD_CHANGE` |
| Second factor (TOTP) | Enrol an authenticator app (setup key + `otpauth://` URI shown in the page, confirm with a code), or disable the factor with a current code; reuses the MFA endpoints below |
| Current session | Session fingerprint (SHA-256 prefix of the session id, never the raw id), sign-in time, last activity and current authorities from `GET /api/me/session`. Sessions are still per-node HTTP sessions; listing or revoking sessions on other devices arrives with the shared session store |
| My recent activity | `GET /api/me/activity`: audit events where the caller is the actor or the user targeted by an admin/lifecycle change — never other users' events |

The sign-in page at `/login` is application-rendered (`web/LoginController`) rather than the
framework-generated one, so every query state works: `/login?logout` (signed out),
`/login?error` (bad credentials) and `/login?mfa=locked` (too many bad TOTP codes). It also lists
configured OIDC providers as sign-in links. (Spring Security 7 matches its generated login page on
the exact URL including the query string, so those states would otherwise return 404.)

## Admin console

Admins open `/console` (linked from the portal header) — a server-rendered console
(static HTML/CSS/JS served by the app, no Node build step in the image) that drives the same REST
API described above, so every action there is policy-checked and audited exactly like a script.

| Tab | What it does |
|---|---|
| Users | Create accounts with roles, filter, enable/disable, edit role assignments, reset a lost TOTP factor |
| Roles & groups | Add roles; create groups and add/remove members |
| Audit | Recent events (filter by action, paged), plus "Verify chain" |
| Policy | The loaded Casbin rules and model text |
| Lifecycle demo | Runs joiner → mover → leaver with a configurable step delay and shows the timeline |
| Webhooks | Subscribe an endpoint (secret shown once), send a test ping, inspect deliveries and retry |

Sign out is a plain `GET /logout` link. A non-admin can load the shell, but every API call behind it
returns `403` from the policy.

## Configuration

All configuration is env-driven (12-factor). See `.env.example` for the full list.

| Variable | Default | Purpose |
|---|---|---|
| `SPRING_PROFILES_ACTIVE` | `demo` | `demo` (H2) or `prod` (Postgres) |
| `SERVER_PORT` | `8080` | HTTP port |
| `ZT_IAM_DB_URL` | H2 file / Postgres | JDBC URL |
| `ZT_IAM_DB_USERNAME` | `sa` / `ztiam` | DB user |
| `ZT_IAM_DB_PASSWORD` | — | DB password |
| `ZT_IAM_ADMIN_USERNAME` | `admin` | Bootstrap admin |
| `ZT_IAM_ADMIN_PASSWORD` | `admin123` | Bootstrap admin password |
| `ZT_IAM_ADMIN_EMAIL` | `admin@example.com` | Bootstrap admin email |
| `ZT_IAM_SCIM_TOKEN` | generated + logged | Bearer token required on `/scim/v2/**` |
| `ZT_IAM_FEDERATION_ENABLED` | `true` | Wire OIDC login (requires a registration) |
| `ZT_IAM_FEDERATION_REQUIRE_VERIFIED_EMAIL` | `true` | Refuse assertions whose email is unverified |
| `ZT_IAM_FEDERATION_DEFAULT_ROLE` | `USER` | Role every federated account receives |
| `ZT_IAM_FEDERATION_GROUPS_CLAIM` | `groups` | Claim carrying the IdP's group list |
| `ZT_IAM_FEDERATION_SYNC_ROLES` | `true` | Recompute federation-owned roles on each login |
| `ZT_IAM_MFA_ENCRYPTION_KEY` | built-in demo key | Base64 32-byte AES key that protects TOTP secrets |
| `ZT_IAM_WEBHOOKS_ENCRYPTION_KEY` | built-in demo key | Base64 32-byte AES key that protects webhook signing secrets |
| `ZT_IAM_WEBHOOKS_DISPATCH_INTERVAL` | `5s` | How often the dispatcher drains due deliveries |
| `ZT_IAM_WEBHOOKS_MAX_ATTEMPTS` | `5` | Attempts before a delivery is marked `FAILED` |
| `ZT_IAM_WEBHOOKS_RETRY_BASE` / `_RETRY_CAP` | `10s` / `5m` | Exponential backoff start and ceiling |
| `ZT_IAM_WEBHOOKS_REQUEST_TIMEOUT` | `5s` | Per-attempt HTTP timeout |
| `ZT_IAM_MFA_ISSUER` | `Zero-Touch IAM` | Label shown in authenticator apps |
| `ZT_IAM_MFA_MAX_ATTEMPTS` | `5` | Bad codes before the pending login is discarded |
| `ZT_IAM_OIDC_ISSUER` | `http://localhost:8080` | Issuer advertised to relying parties |
| `ZT_IAM_OIDC_CLIENT_ID` | `ztiam-console` | Seeded public client |
| `ZT_IAM_OIDC_REDIRECT_URIS` | console callback | Allowed redirect URIs for the seeded client |
| `ZT_IAM_POLICY_FILE` | `classpath:policy/policy.csv` | Authorization policy (mount a reviewed file) |
| `ZT_IAM_POLICY_MODEL` | `classpath:policy/model.conf` | Casbin model |
| `ZT_IAM_BIRTHRIGHT_*` | built-in department map | Department → birthright roles |

## Development

Prerequisites: JDK 21.

```bash
./gradlew build        # compile + test
./gradlew bootRun      # run locally (demo profile, embedded H2)
scripts/lifecycle-demo.sh   # against a running instance: joiner -> mover -> leaver + audit check
```

Package layout: `com.vivek.ztiam` — `user`, `role`, `group`, `directory`, `audit`, `lifecycle`,
`scim`, `federation`, `mfa`, `webhook`, `crypto`, `authz`, `security`, `config`, `web` packages.
Integration tests (`src/test`) exercise the API against H2 in-memory.

## License

Apache-2.0.
