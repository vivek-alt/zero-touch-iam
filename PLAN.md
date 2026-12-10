# Zero-Touch IAM — Project Plan (Java / Spring Boot)

A self-hosted, **single-tenant** Identity & Access Management platform, shipped as a **downloadable OCI image** that runs with one command and **auto-initializes a working baseline for anyone** (admin, roles, policies, OIDC client, MFA config). Its core promise is **zero-touch identity lifecycle**: provisioning, access changes, and deprovisioning happen automatically from events — HR hire/fire, role change, SSO login — with no manual admin work.

---

## 1. What "plug n play" means here (acceptance criteria)

- **Downloadable image.** `docker pull ghcr.io/vivek-alt/zero-touch-iam` then `docker run` boots the whole platform — no source, no build.
- **Runnable with one command.** Single container is fully self-contained (embedded H2 + in-memory session for the demo profile); a `docker compose` profile swaps in PostgreSQL + Redis for real use. Same image, different profile.
- **Inits basics for everyone.** On first boot the image auto-migrates (Flyway) and seeds a working baseline: bootstrap admin, default roles (`admin`, `user`), default jCasbin RBAC/ABAC policy model, default OIDC client, default MFA policy, and a default directory. No manual setup to reach a working SSO login.
- **Reproducible.** `docker compose down -v && up` returns to a clean seeded state; demo events are scripted and re-runnable.

**Definition of done:** a stranger pulls the image, runs one command, and (a) gets a working admin console + SSO login, and (b) can watch a scripted joiner → mover → leaver lifecycle run unattended with a full audit trail.

---

## 2. Scope decisions (locked)

| Decision | Choice |
|---|---|
| Language | **Java 21 LTS** (floor: Java 17) |
| Framework | **Spring Boot 4.2** (Web MVC) |
| Build | **Gradle (Kotlin DSL)** |
| License | **Apache-2.0** (standard for Java OSS; matches the Spring ecosystem) |
| Tenancy | **Single tenant** (one organization/directory) |
| Policy engine | **jCasbin** (embedded, no sidecar → keeps the single image self-contained); OPA documented as future externalization |
| OIDC/OAuth2 | **Spring Security 7 Authorization Server** (now built-in; starter `spring-boot-starter-security-oauth2-authorization-server`) |
| SMS/push MFA | **Mocked providers** (adapter interface; no real gateways in-repo) |
| Deployment | OCI image (Jib/Buildpacks) + `docker compose` for the external-deps profile |

The differentiator is **not** "another SSO server" (Keycloak, Zitadel, authentik, Casdoor, Logto already exist). It is the **automated lifecycle engine** — SCIM + JIT + HR-driven joiner-mover-leaver + policy-driven auto-provisioning/deprovisioning — packaged as a runnable image that inits itself.

---

## 3. Feature catalog (complete)

> Grounded in: SCIM RFC 7642/7643/7644, OIDC/OAuth 2.0, SAML 2.0, FIDO2/WebAuthn, NIST Zero-Trust / ILM playbook, NIST SP 800-63B, and feature surveys of Okta, Entra ID, JumpCloud, OneLogin, RSA G&L, Netwrix.

### A. Zero-touch lifecycle engine (the core)
1. **SCIM 2.0 server (inbound)** — `/Users`, `/Groups`, `/Bulk`, `/.search`, discovery endpoints (`/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`).
2. **SCIM PATCH (PatchOp)** — `add`/`remove`/`replace`, value-path filters, ETags/`If-Match` concurrency.
3. **SCIM soft-deprovision** — `active:false` revokes access immediately (the SOC2-critical behavior); plus hard `DELETE`.
4. **Enterprise User extension** — `employeeNumber`, `department`, `manager`, cost-center, etc.
5. **JIT provisioning (inbound)** — create/update account from OIDC/SAML assertion claims (groups, roles, attrs) on first login.
6. **HRIS source-of-truth sync** — connector pattern (mock HR bundled; Workday/BambooHR shape defined) driving joiners/movers/leavers.
7. **Joiner-Mover-Leaver (JML) automation** — event → workflow → provisioning, no manual step.
8. **Birthright access** — baseline entitlements granted automatically on join by role/department.
9. **Automated re-provisioning** — role change triggers privilege audit + removal of stale access (kills "entitlement creep").
10. **Automated deprovisioning** — termination revokes sessions *and* accounts immediately.
11. **Event bus / webhooks** — every lifecycle event emitted and subscribable (reliable, outbox-driven).
12. **Outbound provisioning** — push to downstream apps via SCIM/LDAP/custom connectors.
13. **Reconciliation jobs** — detect drift and orphaned accounts on a schedule.

### B. Directory / identity store
14. Users, groups (single organization).
15. Custom attributes & schema extensions.
16. Identity/profile linking (merge external IdP identity with internal record).
17. External IdP federation — OIDC + SAML (social + enterprise).
18. LDAP integration (federate from AD/LDAP).
19. **Non-human identities (NHI)** — service accounts, API keys, machine/agent identities with their own lifecycle.

### C. Authentication (AuthN)
20. Passwords + policy (complexity, history, rotation, expiry).
21. **Passwordless — WebAuthn/FIDO2 passkeys** (phishing-resistant primary credential).
22. MFA factors — TOTP, email OTP, SMS OTP (mocked), push (mocked, number-matching), hardware keys.
23. Magic links.
24. Social login (OAuth/OIDC).
25. **SSO provider** — serve apps over OIDC (Spring Authorization Server) + SAML 2.0.
26. Account recovery — email/OTP/CAPTCHA flows, admin-assisted reset.
27. Session management — device tracking, idle timeout, revocation.
28. Risk/adaptive auth — impossible-travel, device posture, step-up.

### D. Authorization (AuthZ)
29. **RBAC** — roles + permissions (Spring Security method security + jCasbin).
30. **ABAC** — attribute-based policies via jCasbin models.
31. **Conditional / context-aware access** — identity + device + location + behavior signals into policy.
32. Least-privilege enforcement.
33. **Segregation of Duties (SoD)** — detect conflicting entitlements.
34. Entitlement management (bundles/packages of permissions).

### E. Governance (IGA)
35. Access requests — self-service app catalog with requests.
36. Approval workflows — multi-stage, escalation, delegation.
37. **Access reviews / certifications** — periodic re-certification campaigns.
38. **Audit trail** — append-only, tamper-evident "who/what/when/where/why".
39. Compliance reports — SOC2, SOX, GDPR, HIPAA, PCI-DSS, NIST 800-53 shapes.
40. Reporting & analytics dashboards.

### F. Privileged access (JIT PAM)
41. **Zero standing privileges / JIT access** — privileges granted only when needed.
42. Ephemeral accounts — one-time-use, auto-deleted.
43. Temporary privilege elevation — request → approve → time-bound grant → auto-revoke.
44. Credential rotation / secrets vault.
45. Session recording/monitoring for privileged use.

### G. Platform & DX (plug n play)
46. Admin console.
47. User self-service portal (profile, MFA, sessions, apps).
48. Public REST API + OpenAPI spec.
49. SDKs (Java first; TS later).
50. Webhooks / event streaming.
51. Theming / white-labeling.
52. OCI image (Jib/Buildpacks), GHCR-published.
53. `.env` config + Flyway auto-migrate + bootstrap seed on first boot.
54. Bundled demo fixtures + lifecycle scenario simulator (mock HR + mock IdP).
55. Observability — Micrometer metrics, structured logs, tracing, health/readiness probes.
56. Abuse protection — rate limiting (Bucket4j), brute-force lockout, CAPTCHA.

---

## 4. Library stack (use libs, don't re-invent)

| Concern | Library | Why |
|---|---|---|
| Runtime | Java 21 LTS | Current LTS, Spring Boot 4.x native |
| Framework | Spring Boot 4.2 (Web MVC) | Current stable; 3.x is OSS-EOL |
| OIDC/OAuth2 IdP | **Spring Security 7 Authorization Server** (built-in) | Certified, no separate project to pin |
| OAuth2/OIDC federation (client) | Spring Security OAuth2 Client | Social + enterprise login |
| SAML SP federation | Spring Security SAML 2.0 SP | Login via external SAML IdP |
| SAML IdP (stretch) | OpenSAML | Serving SAML apps |
| SCIM 2.0 server | **Captain Goldfish `scim-sdk-server`** | RFC 7643/7644 implementation: PatchOp, filtering, ETags |
| Passkeys / WebAuthn | **Spring Security 7 native `spring-security-webauthn`** | `http.webAuthn(...)` — no third-party lib |
| TOTP | in-house RFC 6238 (`mfa/Totp.java`) | No maintained Java TOTP lib; the common one is from 2020 and pulls QR/ZXing |
| Password hashing | **Argon2id** (`argon2-jvm`) via `DelegatingPasswordEncoder` | NIST-recommended KDF |
| Policy engine | **jCasbin** | Embedded RBAC/ABAC, policy-as-code files, no sidecar |
| Persistence | Spring Data JPA + Hibernate | Standard |
| Migrations | **Flyway** | Versioned, auto-applied on boot |
| DB (prod) / (demo) | PostgreSQL / H2 | External in compose, embedded for single-container |
| Sessions/cache | Spring Session + Redis / in-memory | Same code, profile-switched |
| Async events + outbox | **Spring Modulith** | `@ApplicationModuleListener` + transactional outbox + event registry |
| Webhooks | outbox-driven dispatcher | Reliable delivery, idempotent |
| API docs | springdoc-openapi | OpenAPI/Swagger auto-generated |
| Observability | Micrometer + Actuator + OpenTelemetry | Metrics, tracing, health |
| Rate limiting | Bucket4j | Token bucket, pluggable |
| Validation | Jakarta Bean Validation | Input validation everywhere |
| Testing | JUnit 5, Testcontainers, RestAssured, MockMvc | Real-DB integration tests |
| Build | **Gradle (Kotlin DSL)** | Modern, cache-friendly, wrapper-pinned |
| Container | Jib (or Cloud Native Buildpacks) | Reproducible OCI image, no Dockerfile daemon |

---

## 5. Architecture

```
   IdP (Okta/Entra/Keycloak) ──▶ SCIM 2.0 server (scim-sdk-server)
   HRIS (Workday/mock)      ──▶ HR connector
   SSO assertion            ──▶ JIT provisioning
                                      │
                          Spring Application Events + Modulith outbox
                                      │
   ┌──────────────────────────────────▼────────────────────────────────┐
   │                     Spring Boot application                        │
   │  ┌──────────────┐  ┌───────────────────┐  ┌────────────────────┐  │
   │  │ AuthN:        │  │ Lifecycle engine   │  │ Policy engine      │  │
   │  │ SAS + SAML +  │  │ (JML workflows,    │  │ jCasbin (RBAC/ABAC)│  │
   │  │ WebAuthn/TOTP │  │  birthright, recon) │  │ + Spring Security │  │
   │  └──────────────┘  └───────────────────┘  └────────────────────┘  │
   │  ┌──────────────┐  ┌───────────────────┐  ┌────────────────────┐  │
   │  │ Audit (append │  │ Bootstrap/init     │  │ REST API + OpenAPI │  │
   │  │ only)         │  │ (auto-seed)        │  │ + webhooks         │  │
   │  └──────────────┘  └───────────────────┘  └────────────────────┘  │
   └──────────────┬────────────────────────────────────────────────────┘
                  │ Spring Data JPA
        ┌─────────┴──────────┐
        │ PostgreSQL (compose)│   Redis (sessions/cache, compose)
        │ H2 (single container)│   in-memory (single container)
        └────────────────────┘
```

**Maven multi-module monorepo:**

```
zero-touch-iam/
├── docker-compose.yml          # app image + postgres + redis (prod profile)
├── .env.example
├── pom.xml                     # parent, BOM, versions
├── apps/
│   ├── api/                    # Spring Boot app (all modules wired)
│   ├── admin/                  # React admin console (Vite + Mantine)
│   └── portal/                 # React user self-service portal
├── modules/                    # Maven modules
│   ├── core/                   # domain entities, shared types
│   ├── scim/                   # scim-sdk-server wiring + handlers
│   ├── authn/                  # SAS, WebAuthn, TOTP, MFA policies
│   ├── authz/                  # jCasbin engine + Spring Security adapter
│   ├── lifecycle/              # JML workflow, outbox events
│   ├── governance/             # requests, approvals, reviews, SoD
│   ├── audit/                  # append-only event log
│   ├── bootstrap/              # Flyway + seed + auto-init
│   └── integration/            # connectors (HRIS, LDAP, SCIM outbound)
├── demo/
│   ├── mock-hris/              # scripted HR event source
│   └── scenario/               # joiner → mover → leaver runner
└── policy/                     # jCasbin model.conf + policy.csv (versioned)
```

**Bootstrap ("init basics for everyone"):** on first boot, Flyway migrates; `bootstrap` module seeds admin credential (env or generated+printed), `admin`/`user` roles, default jCasbin model+policy, default OIDC client (`admin-console`), default MFA/password policy, and a `demo` directory. Everything is overridable via `.env`.

---

## 6. Best-practices checklist (built in, not bolted on)

- **12-factor config** — env-driven; no config in code; secrets via env/`.env` (Vault-ready).
- **Secure defaults** — HTTPS-first, secure/HttpOnly/SameSite cookies, CSRF, strict CORS, security headers, HSTS.
- **Password & credential guidance** — NIST SP 800-63B (Argon2id, no forced rotation, breach-list check); passkeys as phishing-resistant default.
- **Least privilege & zero standing privileges** — JIT/elevation, ephemeral identities, per-service DB roles.
- **Defense in depth** — layered AuthN/AuthZ, rate limiting, lockout, CAPTCHA on sensitive flows.
- **Reliable side effects** — transactional outbox (Spring Modulith) for events/webhooks; idempotent provisioning handlers.
- **Immutable audit** — append-only, no update/delete, hash-chained.
- **Test pyramid** — unit (JUnit 5), slice (MockMvc), integration (Testcontainers Postgres/Redis), E2E (scenario runner).
- **Observability** — structured JSON logs, Micrometer metrics, OpenTelemetry tracing, `/actuator/health` liveness+readiness.
- **Supply chain** — pinned versions, SBOM, image scanning (Trivy), image signing, Renovate/Dependabot.
- **Conventional commits + semantic versioning**, CI (GitHub Actions) runs build/test/scan/publish on tag.
- **API hygiene** — OpenAPI-first, input validation, uniform error model, pagination/filtering on list endpoints.

---

## 7. Phased roadmap

### Phase 0 — Image that boots and inits (≈3–4 days)
Maven multi-module skeleton, Docker Compose + Jib image, `.env`, Flyway + bootstrap seed, H2/Postgres profiles, health checks, OpenAPI, CI. **Gate: `docker pull` + `docker run` boots green, auto-seeds, serves a working login.**

### Phase 1 — MVP: the zero-touch loop (≈2–3 weeks)
- Directory: users, groups, custom attributes.
- SCIM 2.0 inbound (`scim-sdk-server`: Users/Groups + discovery + PatchOp + `active:false`).
- JIT provisioning from OIDC.
- AuthN: password (Argon2id) + TOTP MFA + OIDC SSO (Spring Authorization Server).
- AuthZ: RBAC (Spring Security + jCasbin).
- JML automation engine (Spring Modulith outbox) + append-only audit.
- Admin console (users/groups/roles/apps/audit) + user portal (profile/MFA/sessions).
- Demo simulator + scenario runner (joiner → mover → leaver in ~60s).
- **Gate: full zero-touch lifecycle runs unattended end-to-end with audit trail.**

### Phase 2 — Governance + wider AuthN/AuthZ (≈3–4 weeks)
ABAC/conditional access via jCasbin, access requests + approval workflows, access reviews/certifications, SoD detection, passkeys/WebAuthn + magic links + social login, SAML SP federation + LDAP, NHI (service accounts/API keys), compliance reports.

### Phase 3 — Privileged access + hardening (≈2–3 weeks)
JIT PAM (ephemeral accounts, temporary elevation, credential rotation), risk/adaptive auth, reconciliation jobs, Bucket4j rate limiting + CAPTCHA + session controls, Redis session store, observability + HA.

### Phase 4 — Ecosystem (ongoing)
Java + TS SDKs, HRIS connectors (Workday/BambooHR), SAML IdP (OpenSAML), OPA externalization option, theming/white-label polish, docs site.

---

## 8. Decisions (locked)

1. **Java version** — Java 21 LTS.
2. **Policy engine** — jCasbin (embedded).
3. **Build tool** — Gradle (Kotlin DSL).
4. **SAML IdP** — Phase 4 (OpenSAML); OIDC IdP is the Phase-1 default.
5. **Image registry** — GHCR (`ghcr.io/vivek-alt/zero-touch-iam`).

---

## 9. Sources

- SCIM 2.0 — RFC 7642/7643/7644; Clerk SCIM guide; Okta SCIM docs; Go `scim` package reference (semantics)
- JIT vs SCIM — WorkOS, Docker, Casdoor provisioning guides
- ILM feature set — NIST idmanagement.gov ILM Playbook, Netwrix ILM guide, RSA Governance & Lifecycle, WSO2 ILM
- IAM vendor feature surveys — eSecurity Planet, JumpCloud, StackBriefly
- OSS IdP comparison — Casdoor vs Keycloak vs authentik vs Zitadel vs Logto vs Ory
- Passwordless/MFA — Auth0, Microsoft Entra, LoginRadius, AWS Builder Center; NIST SP 800-63B
- JIT PAM — ManageEngine PAM360, JumpCloud, Palo Alto ZSP, Keeper, SSH PrivX
- Java libs — Spring Authorization Server, Spring Security, Captain Goldfish scim-sdk-server, webauthn4j, jCasbin, Spring Modulith
