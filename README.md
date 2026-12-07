# Zero-Touch IAM

A self-hosted, **single-tenant** Identity & Access Management platform whose core promise is
**zero-touch identity lifecycle**: provisioning, access changes, and deprovisioning happen
automatically from events (HR hire/fire, role change, SSO login) — no manual admin work.

Shipped as a downloadable OCI image that runs with one command and **auto-initializes a working
baseline on first boot** (bootstrap admin, default policies, working SSO).

> **Status:** Phase 0 — bootable image with auto-seed, form/basic login, health checks.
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

| Path | Description |
|---|---|
| `GET /actuator/health` | Liveness + readiness (no auth) |
| `GET /actuator/metrics` | Micrometer metrics (auth required) |
| `GET /login` | Form login |
| `GET /api/me` | Current authenticated user (basic or form) |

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

## Development

Prerequisites: JDK 21.

```bash
./gradlew build        # compile + test
./gradlew bootRun      # run locally (demo profile, embedded H2)
```

Package layout: `com.vivek.ztiam` — `user`, `security`, `config`, `web` packages.

## License

Apache-2.0.
