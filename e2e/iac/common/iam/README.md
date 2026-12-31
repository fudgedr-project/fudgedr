# IAM policy templates

These JSON templates show the prefix-scoped S3 policies for each fudgedr host
role (STO-016, STO-017, STO-022). Replace every placeholder before applying a
policy out of band; `fudgectl` does not manage IAM:

- `<bucket>` — the S3 bucket from `[s3].bucket`.
- `<project>` — the `[project].name`.
- `<env>` — the environment name (`production`, `staging`, ...).
- `<target-env>` — the live drill target environment for a live drill context
  host (for example `staging` when the live context reads `production`).

| Template | Role | Scope |
|---|---|---|
| `coordinator.json` | Production coordinator | Read/write under `<project>/<env>/` (run records, tombstones, markers, leases, probes, state, `restic/`); `DeleteObject` only under `restic/`, `locks/`, `state/`, `probes/`, and `live/` (never `runs/` or `drills/`) |
| `peer.json` | Production peer | Read under `<project>/<env>/runs/*` (signed run records and tombstones for restore verification; `ListBucket` includes `<project>/<env>/runs/tombstones/*` so missing-tombstone probes return `NoSuchKey`), `<project>/<env>/restic/*`, and the exact `<project>/<env>/locks/lease.json` object; write/abort-multipart only under `restic/data/*`, `restic/index/*`, `restic/snapshots/*`, and `restic/locks/*` (never `restic/keys/*` or `restic/config`); `DeleteObject` only on `restic/locks/*`; no access to drill markers, production state, production lease writes, or probes (STO-016) |
| `drill.json` | Standalone offline drill host | Read-only `runs/`, `drills/`, `restic/`, and the lease object under `<project>/<env>/` (STO-017) |
| `operator-read-only.json` | Operator audit/verification | Read-only `<project>/<env>/` |
| `live-target.json` | Live drill context host | Exact STO-022 policy: read production `runs/`, `drills/`, `restic/` and the exact production `locks/lease.json`; read/write/delete `live/<target-env>/` (including its live control lease and live probes); never write/delete the production lease; no access to production `state/`, `probes/`, or production `locks/` keys |

Keep policies prefix-scoped: every object resource must include
`<project>/<env>/` (and the role-specific sub-prefix), and `s3:ListBucket`
must carry an `s3:prefix` condition. List the exact
`<project>/<env>/locks/lease.json` object in `s3:prefix` where a role needs to
read or probe the lease; never add `locks/*`. Never grant bucket-wide object
access or unscoped `ListBucket`. The live-target template mirrors the normative
STO-022 policy in `spec/requirements/storage.md`; if the two diverge, STO-022
wins.
