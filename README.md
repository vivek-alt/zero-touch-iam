# Zero-Touch IAM

A self-hosted, **single-tenant** Identity & Access Management platform whose core promise is
**zero-touch identity lifecycle**: provisioning, access changes, and deprovisioning happen
automatically from events (HR hire/fire, role change, SSO login) — no manual admin work.

Shipped as a downloadable OCI image that runs with one command and **auto-initializes a working
baseline on first boot** (bootstrap admin, default policies, working SSO).

> **Status:** Phase 1 — directory (users, roles, groups) with RBAC, a tamper-evident audit trail,
> and an HRIS-driven joiner-mover-leaver engine. SCIM, JIT provisioning and the console are next.
> Full feature catalog and roadmap in [`PLAN.md`](PLAN.md).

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
| `GET /login` | none | Form login |
| `GET /api/me` | any user | Current user + granted authorities |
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
| `GET /api/audit/verify` | `ADMIN` | Recompute the hash chain and report the first broken sequence |
| `POST /api/admin/lifecycle/sync` | `ADMIN` | Replay the HRIS feed (idempotent) |

Authenticate with HTTP Basic (`curl -u admin:admin123 …`) or the form login. Unauthenticated API
calls return `401`; insufficient roles return `403`; errors use RFC 9457 `application/problem+json`.
CSRF protection applies to browser flows but is skipped under `/api/**`, since API clients
authenticate per request rather than with session cookies.

## Authorization model

Roles are directory records; each role becomes a `ROLE_<NAME>` authority at login. `ADMIN` gates
the admin and audit APIs; `USER` is the birthright role assigned when none is specified. Roles are
managed through `/api/admin/roles` and assigned per user, so the model stays data-driven rather than
hard-coded in the security configuration.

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

Birthright access is configuration rather than code:

```yaml
zt-iam:
  birthright:
    Engineering: [USER, ENGINEERING]
    default: [USER]
```

Roles referenced here are seeded on boot, and HR-provisioned accounts receive a random secret (no
human knows it), so activation goes through account recovery.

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
| `ZT_IAM_BIRTHRIGHT_*` | built-in department map | Department → birthright roles |

## Development

Prerequisites: JDK 21.

```bash
./gradlew build        # compile + test
./gradlew bootRun      # run locally (demo profile, embedded H2)
```

Package layout: `com.vivek.ztiam` — `user`, `role`, `group`, `directory`, `audit`, `security`,
`config`, `web` packages. Integration tests (`src/test`) exercise the API against H2 in-memory.

## License

Apache-2.0.
