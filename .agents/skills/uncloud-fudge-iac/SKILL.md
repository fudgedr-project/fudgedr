---
name: uncloud-fudge-iac
description: Author and operate an Uncloud + fudgedr (fudge) infrastructure-as-code repository: Compose topology, fudge.toml overlays, host/S3/IAM provisioning, backup/drill/recovery scripts, and ingress with x-ports/x-caddy for Tailscale, Cloudflare, and Bunny.net. Use when scaffolding or editing a fudgedr IaC repo, adding an app to Uncloud with fudgedr disaster recovery, configuring x-caddy/Caddy ingress, or debugging deploy/recover/ingress.
---

# Uncloud + fudgedr IaC repo authoring

This skill is for authoring an application IaC repo that deploys with Uncloud (`uc`) and protects data with fudgedr (`fudgectl`/`fudge`): quiesce, verified backups, offline/live restore drills, and recovery.

Normative behavior lives in `../spec/` (requirements are cited by ID). Reference implementations:

- `e2e/iac/memos/` — SQLite-only app, single-host staging, full recovery/verify scripts.
- `e2e/iac/nextcloud/` — Postgres + volume + path drivers, multi-host production.
- `e2e/iac/erpnext/` — another Postgres/volume/path app.
- `e2e/iac/common/` — shared `lib.sh`, `deploy.sh`, `recover.sh`, `recover-jq.sh`, `dr.sh`, IAM templates.
- `docs/iac-opentofu-example/` — optional OpenTofu/Terraform for S3, IAM roles, and cloud-init hosts.
- `docs/reference-config.md`, `docs/reference-env.md` — canonical config and env keys.
- `references/fudgedr-iac.md` — config/secret/recovery contract detail.
- `references/ingress-x-caddy.md` — x-caddy + Tailscale/Cloudflare/Bunny.net ingress playbook.

## Non-negotiable invariants

1. **Never start the app before data is restored** (RST-014, TST-008). Recovery is two-phase:
   - **Data phase:** deploy data services and volumes only; no app containers, no app init/schema/readiness hooks.
   - **Restore phase:** run `fudgectl recover` between phases; it never runs `uc deploy` and leaves app services stopped/absent (RST-012, RST-013).
   - **App phase:** `uc deploy` the full app; the IaC owns readiness and ingress.
   `deploy.sh` is a normal deployment and must never be used as a recovery path. A failed restore or recover never starts the app (SAF-017).
2. **Config is strict schema 1** (CFG-001/002/003/005). Unknown keys fail closed. Scalars/arrays replace; `[hosts.*]`/`[drivers.*]` merge by key. Compose files are operator-local and never shipped to hosts (CFG-012).
3. **Secrets never enter git, Compose literals, or Terraform state.** `env.<env>.sh` is a `0600` regular non-symlink file; commit only `env.<env>.sh.example`. Use `secret://<name>` in Compose with `x-command`/`file`/`environment` secret sources. Uncloud secrets are env vars only (no secret file mounts); use `configs` for files.
4. **Docker and Uncloud are IaC-provisioned** on every host, including the drill host. fudgedr never installs Docker; `[drill].install_docker = true` is rejected (PROV-006). The drill host is standalone outside the Uncloud cluster (DRL-001). The live drill target is a separate non-production Uncloud context (DRL-007, DRL-013).
5. **Every writable app volume and bind mount is a declared driver component** with a stable name (CFG-008, CFG-013). Every writer of declared storage is in `[quiesce].services` (CFG-006). Use absolute bind-mount sources; relative bind mounts are rejected by Uncloud.
6. **Ingress is app-phase only.** Data phase deploys only data services, so app `x-ports`/`x-caddy` and app readiness hooks must not run before restore.
7. **Do not mix Caddy management modes.** Compose-managed `caddy` service is deployed with `uc deploy`; `uc caddy deploy` replaces its image, global config, env, and mounts. Pick one.

## Repo layout

| Path | Purpose |
|---|---|
| `compose.yaml` | Shared app topology: images, env `secret://...`, volumes, healthchecks. |
| `compose.<env>.yaml` | Env overlay: `x-context`, `x-machines`, `x-ports`/`x-caddy`, secret sources. |
| `fudge.toml` | Schema-1 base fudge config: project, schedule, S3, signing key, retention, quiesce, drivers. |
| `fudge.<env>.toml` | Env overlay: `uncloud_context`, coordinator, compose file list, hosts, drill host, driver hosts. |
| `fudge.<live-env>.toml` | Live-target overlay: separate context/hosts, `[drill] live_target = true`, cadences `off`, no drill host. |
| `env.<env>.sh` / `.example` | Operator secrets (0600, gitignored) and committed template. |
| `app.env` | Declarative manifest for common scripts: `DATA_DRIVER`, `DATA_DB_SERVICE`, `APP_UID`, `APP_GID`. |
| `deploy.sh` | Normal `uc deploy` + app bootstrap; **not** a recovery path. |
| `bootstrap.sh` | Idempotent post-deploy app init/config; never run during recover. |
| `recover.sh` | Two-phase recovery: data phase → `fudgectl recover` → full app deploy. |
| `verify.sh` / `exercise.sh` | App API verification/mutation helpers (used by Tier 3 e2e). |
| `dr.sh`, `lib.sh` | Thin `fudgectl` wrapper and shared helpers (copy/adapt `e2e/iac/common/`). |
| `Caddyfile` / `global.Caddyfile` | Optional global or per-service Caddy config for `x-caddy`. |
| `policies/` or `*.tf` | Generated role IAM policies and optional OpenTofu/Terraform. |

## Authoring workflow

### 1. Start from scaffold

```sh
fudgectl scaffold --dir ./myapp --project myapp
# add a live drill target overlay/env file:
fudgectl scaffold --dir ./myapp --project myapp --with-live-target
# add later without touching existing files:
fudgectl scaffold --dir ./myapp --project myapp --only-live-target
fudgectl scaffold --dir ./myapp --project myapp --only-env
```

`scaffold` writes `fudge.toml`, `fudge.<env>.toml`, `env.<env>.sh` (0600), `fudge.<env>.signing.pub`, `compose.yaml`, `.gitignore`, and optionally `fudge.<env>-live.toml` + `env.<env>-live.sh`. It refuses to overwrite existing files.

### 2. Author Compose topology

- Base `compose.yaml`: shared service topology and healthchecks. Use `secret://name` for passwords/tokens. Separate **data services** (e.g. `db`) from **app services** so the recovery data phase can deploy data only.
- Env overlay `compose.<env>.yaml`: set `x-context: <context>`, `x-machines: [<machine>]`, and ingress:
  - simple HTTP(S): `x-ports: ["app.example.com:8080/https"]`
  - custom Caddy routing/headers/auth/multiple services: `x-caddy: ./Caddyfile` (multiline inline only; see ingress reference)
- Declare top-level `secrets:` with `x-command: op read ...`, `file:`, or `environment:`; reference them as `secret://name`.
- Volumes: every named volume and writable bind mount needs a matching `[drivers.*]` component in fudge config. Read-only binds and `tmpfs` are exempt. Use absolute host paths (e.g. `/srv/app/config`).
- Do not put app migrations/schema/readiness bootstrap in a data service. Put app init in `x-pre_deploy`/`bootstrap.sh` only on the app service, so the data phase never triggers it.
- `fudge.<env>.toml`'s `[project].compose` must list the full file set for that env (arrays replace, they do not append).

### 3. Author fudge config

Base `fudge.toml` (see `docs/reference-config.md` and `references/fudgedr-iac.md`):

```toml
schema = 1

[project]
name = "myapp"
schedule = "daily 02:00"
compose = ["compose.yaml"]

[retention]
keep_last = 7
keep_failed_days = 7

[s3]
endpoint = "https://s3.example.com"
bucket = "myapp-dr-prod"

[signing]
public_key = "<base64-ed25519-public-key>"

[lease]
ttl = "15m"

[validation]
read_data_subset = "5%"
dump_parse = false

[healthchecks]
period = "24h"
grace = "1h"

[drill]
live_context = "myapp-staging"
offline_every = "30d"
live_every = "90d"
grace = "24h"

[quiesce]
services = ["app"]

[drivers.myapp_db]
type = "postgres"
service = "db"
database = "myapp"
globals = "iac"
aliases = ["db"]
```

Env overlay `fudge.<env>.toml`:

```toml
uncloud_context = "myapp-prod"

[project]
coordinator = "myapp-prod-1"
compose = ["compose.yaml", "compose.production.yaml"]

[hosts.myapp-prod-1]
ssh = "root@10.0.0.51"
# host_key = "ssh-ed25519 AAAA... operator-pinned-key"

[hosts.myapp-prod-2]
ssh = "root@10.0.0.52"

[drill]
host = "root@drill.example.com"

[drivers.myapp_db]
host = "myapp-prod-1"
```

- Driver `host` may be omitted only in a single-host env or when the Compose service declares exactly one `x-machines` entry; otherwise declare it. `coordinator` defaults to the sole host; declare it in multi-host envs.
- Production `[drill].host` must be standalone, direct-SSH, outside the cluster. Disable a cadence with `"off"` to omit its host/context requirement.
- Live target overlay (`fudge.<env>-live.toml`): separate non-production `uncloud_context` and hosts, same `[s3]` endpoint/bucket and `[signing].public_key`, `[drill] live_target = true`, `offline_every = "off"`, `live_every = "off"`, no `[drill].host`. Production overlay sets `[drill].live_context = "<live-context>"`.
- Validate early and often:

```sh
fudgectl --env production config validate
fudgectl --env production config get --raw
fudgectl --env staging config validate
```

### 4. Author operator secrets

`env.<env>.sh` (0600, gitignored) uses declarative `KEY=VALUE` syntax; `op://...` references are resolved locally. Commit only `env.<env>.sh.example`. Role-scoped keys (STO-014/016/017/022; exact rules in `docs/reference-env.md`):

| Role | Keys |
|---|---|
| Coordinator | `FUDGE_S3_WRITE_ACCESS_KEY_ID/SECRET`, `RESTIC_PASSWORD`, `FUDGE_SIGNING_PRIVATE_KEY`, `HEALTHCHECKS_PING_KEY` |
| Peer | `FUDGE_S3_PEER_ACCESS_KEY_ID/SECRET` (restic-prefix scoped), `RESTIC_PASSWORD_PEER` |
| Drill host | `FUDGE_S3_READONLY_ACCESS_KEY_ID/SECRET`, `RESTIC_PASSWORD_DRILL` |
| Live target | `FUDGE_S3_ACCESS_KEY_ID/SECRET` (live-control scoped), `RESTIC_PASSWORD_LIVE_TARGET` (or its own `RESTIC_PASSWORD`) |
| Operator only | `HEALTHCHECKS_API_KEY`, optional `HEALTHCHECKS_PING_URL_*` |

`RESTIC_PASSWORD_PEER` and `RESTIC_PASSWORD_DRILL` are required and must be distinct from coordinator `RESTIC_PASSWORD` (shared-key fallback only with `FUDGE_ALLOW_SHARED_RESTIC_KEYS=1` and warnings). `HEALTHCHECKS_API_KEY` never ships to hosts. `FUDGE_S3_WRITE_*` is not for peers unless legacy fallback explicitly enabled.

### 5. Provision hosts, S3, and IAM

- Use `docs/iac-opentofu-example/` as a starting point: S3 bucket with Versioning + Object Lock capability, four role IAM users/policies, optional EC2 hosts whose cloud-init installs Docker and pinned Uncloud. `hosts = []` if hosts are provisioned elsewhere.
- Hosts must be Linux (Debian 13 in the examples) with Docker and Uncloud initialized; production coordinator/peer machine names must match `[hosts.<name>]` and `/var/lib/uncloud/machine.json` (CFG-010/011, PROV-001). Drill host is separate, direct SSH, Docker via IaC.
- Generate least-privilege policies from the config, apply out of band, and put access keys only in `env.<env>.sh`:

```sh
for role in coordinator peer drill live-target; do
  fudgectl --env production iam policy --role "$role" > "policies/$role.json"
done
```

- Keep policies prefix-scoped to `<project>/<env>/`; never grant bucket-wide access or unscoped `ListBucket`. Live-target policy must match STO-022. For Cloudflare R2, Backblaze B2, MinIO, etc. adapt policy syntax (see `e2e/iac/common/iam/README.md`).
- Object Lock: leave default retention off or apply evidence-only retention to `runs/`, `drills/`, `restic/` (excluding `restic/locks/*`) so `locks/`, `state/`, `probes/` remain deletable.

### 6. Author IaC scripts

Copy/adapt `e2e/iac/common/` and the app-specific scripts in `e2e/iac/memos/`:

- `dr.sh` wraps `fudgectl --config fudge.toml --env "${ENV:-production}" "$@"`; `lib.sh` loads the canonical merged config via `fudgectl config get --raw` and provides `uc_exec`, `uc proxy` helpers, path-dir creation, etc.
- `deploy.sh <env>`: normal deploy only — resolve context/compose via merged config, create path-driver dirs, `uc --context "$CONTEXT" deploy -y ...`, then `./bootstrap.sh "$ENV"`.
- `bootstrap.sh <env>`: idempotent post-deploy app setup (admin account, declarative config, etc.); never called by recovery.
- `recover.sh <env> [flags]`: implement the two-phase contract using `fudgectl recover --plan --json`:
  1. **Data phase:** `uc deploy -y "${COMPOSE[@]}" "$service"` for each `data.phase1_services[]`; create missing `data.volumes[]` with `uc volume create <name> -m <machine>`; create `data.path_dirs[]` over SSH with configured owner/mode (or `APP_UID`/`APP_GID`, default mode `0770`).
  2. **Restore phase:** `fudgectl recover` (never `uc deploy`); it leaves app services stopped/absent.
  3. **App phase:** `uc deploy -y "${COMPOSE[@]}"` full app; readiness and ingress are owned here.
  `--dry-run`/`--plan` must be read-only; non-dry-run requires `--yes` or a TTY confirmation; abort before app phase on any failure.
- `verify.sh`/`exercise.sh`: use `uc proxy <service> 0:<port>` for internal API access rather than relying on ingress; verify restored data after recovery.

### 7. Configure ingress

Choose the simplest path that meets the requirement:

| Requirement | Use |
|---|---|
| Internal-only service | Do not publish; use service DNS names internally and `uc proxy` for operator checks. |
| Simple public HTTP(S) hostname | `x-ports: ["app.example.com:8080/https"]`; DNS A/AAAA to cluster hosts; Caddy auto HTTPS. |
| Path routing, redirects, headers, auth, multiple services/domains, custom TLS/DNS | `x-caddy` (per-service) + global Caddyfile when needed. |
| Public behind Cloudflare proxy or Tunnel | `x-caddy`/global Caddyfile + Cloudflare DNS-01 token or `cloudflared` service; see ingress reference. |
| Bunny DNS/CDN | Custom Caddy image with `caddy-dns/bunny`; global wildcard site; see ingress reference. |
| Private tailnet access | `tailscale serve` to a loopback host port, or custom Caddy image with `caddy-tailscale`; see ingress reference. |

Always read `references/ingress-x-caddy.md` before writing `x-caddy` or global Caddy config. Key rules:

- `x-caddy` cannot coexist with HTTP/HTTPS `x-ports` on the same service; host-mode TCP/UDP `x-ports` are allowed.
- Inline `x-caddy` must be multiline (`|` block) or a file path; a single-line string is treated as a file path.
- Use `{{upstreams}}`, `{{upstreams 8080}}`, `{{upstreams "api" 9000}}`; never hardcode container IPs. Import `common_proxy` for retries/passive health.
- Custom Caddy images must include `github.com/unlabs-dev/caddy-uncloud/storage` and keep the required Compose mounts/env/ports; `uc caddy deploy` cannot inject env tokens (use Compose-managed `caddy` service).
- After deploying, run `uc --context <ctx> caddy config` and check for skipped invalid configs; verify certs with `uc caddy cert ls`.

### 8. Validate and operate

```sh
fudgectl --env production config validate
fudgectl --env production init --allow-tofu     # requires --allow-tofu if host keys unset
fudgectl --env production sync
fudgectl --env production doctor
./deploy.sh production                          # normal deploy + bootstrap
fudgectl --env production backup run --dry-run
fudgectl --env production backup run
fudgectl --env production drill offline --dry-run
fudgectl --env production drill offline
# Live target: provision/sync/deploy staging before first live drill
fudgectl --env staging config validate
fudgectl --env staging init --allow-tofu
fudgectl --env staging sync
fudgectl --env staging doctor
./deploy.sh staging
fudgectl --env production drill live --dry-run
fudgectl --env production drill live
./recover.sh production --dry-run
./recover.sh production --yes
fudgectl --env production verify
fudgectl --env production status
```

- `doctor` checks config, hosts, binaries, S3 access, signed evidence, drill SLAs, freshness.
- After recovery app phase, run the app's `verify.sh`/API checks to prove restored data.
- `uc --context <ctx> caddy config` / `uc inspect caddy` / `uc caddy cert ls` / `uc caddy logs` debug ingress.

## Pitfalls checklist

- **Recovery:** never `uc deploy` the full app before `fudgectl recover`; never run `bootstrap.sh` or migrations in the data phase; never let a failed restore start the app.
- **Config:** schema 1 only; no unknown keys; env overlay `compose` arrays must be complete; live target must be a separate context with `live_target = true` and no timer; drill host must be standalone.
- **Storage:** every writable mount/volume declared; writers in `[quiesce].services`; absolute bind sources; component names stable (renaming breaks restore mapping unless aliased).
- **Secrets:** env files `0600`; commit only `.example`; no keys in Terraform state; role keys distinct; live target policy exact STO-022 scope.
- **Ingress:** `x-caddy` + ingress `x-ports` conflict; single-line `x-caddy` treated as file; bcrypt `$` hashes interpolated by Compose unless in a file or escaped `$$`; invalid service x-caddy is skipped (check `uc caddy config`); don't shadow Uncloud's `http://` health-check site; don't mix `uc caddy deploy` with Compose-managed Caddy.
- **Proxies:** never trust `X-Forwarded-For`/`CF-Connecting-IP`/`X-Real-IP` without `trusted_proxies`; use Full (strict) with Cloudflare, not Flexible; refresh Cloudflare/Bunny IP ranges; bypass CDN cache for admin/API/auth.
- **Tailscale:** `tailscale serve` adds identity headers and strips spoofed ones; backend should listen on loopback; `tailscale_auth`/identity headers do not cover tagged devices; Funnel has no identity headers; a global Caddy service using caddy-tailscale must be pinned to one machine or use distinct node identities.

## References

- `references/ingress-x-caddy.md` — x-caddy mechanics and Tailscale/Cloudflare/Bunny.net recipes.
- `references/fudgedr-iac.md` — config fields, secret scopes, recovery contract, and verification detail.
- Uncloud: <https://uncloud.run/docs/concepts/ingress/overview>, <https://uncloud.run/docs/concepts/ingress/publishing-services>, <https://uncloud.run/docs/concepts/ingress/managing-caddy>, <https://uncloud.run/docs/compose-file-reference/extensions>
- Caddy: <https://caddyserver.com/docs/caddyfile/options>, <https://caddyserver.com/docs/automatic-https>
- Uncloud Caddy image: <https://github.com/unlabs-dev/caddy-uncloud>
- DNS modules: <https://github.com/caddy-dns/cloudflare>, <https://github.com/caddy-dns/bunny>
- Tailscale Caddy: <https://github.com/tailscale/caddy-tailscale>, <https://tailscale.com/docs/features/tailscale-serve>
- Bunny CDN origin headers: <https://bunny.net/docs/cdn/request-headers-to-origin>, IPs: <https://bunny.net/docs/cdn/ip-addresses>
- Cloudflare IPs: <https://www.cloudflare.com/ips-v4>, <https://www.cloudflare.com/ips-v6>; headers: <https://developers.cloudflare.com/fundamentals/reference/http-request-headers/>
