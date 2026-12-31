# fudgedr OpenTofu/Terraform reference example

Minimal reference wiring for fudgedr infrastructure. It is compatible with
OpenTofu and Terraform (>= 1.6) and provisions:

- One S3 bucket with Versioning enabled and S3 Object Lock capability.
- Four role-scoped IAM users and managed policies: `coordinator`, `peer`,
  `drill`, and `live-target`, generated from the canonical
  `fudgectl iam policy --role <role>` templates (STO-016, STO-017, STO-022).
- Optional EC2 hosts whose cloud-init installs Docker and the pinned Uncloud
  daemon (`uncloudd`) through the official Uncloud installer. fudgectl itself
  never installs Docker (CFG-010, PROV-001).

This example contains no credentials or secrets. AWS credentials come from the
standard AWS provider chain (environment variables, shared profile, or SSO),
and access keys are created out of band so they never land in Terraform state.

## 1. Generate the four IAM policy files

Run from this directory against the fudge config that owns the bucket. The
output files are gitignored; `fudgectl iam policy` substitutes the configured
bucket, project, environment, and (for `live-target`) target environment into
the embedded templates.

```sh
mkdir -p policies
for role in coordinator peer drill live-target; do
  fudgectl --config ../../e2e/iac/nextcloud/fudge.toml --env production \
    iam policy --role "$role" > "policies/$role.json"
done

# Optional audit/operator policy (not managed by this example):
# fudgectl --config ../../e2e/iac/nextcloud/fudge.toml --env production \
#   iam policy --role operator-ro > policies/operator-read-only.json
```

Replace the config path and environment with your own `fudge.toml` and
`--env`. The live-target policy requires the production config plus its
`live_context` overlay to resolve `<target-env>`.

## 2. Configure variables

Copy the following placeholder example to `example.tfvars` and replace every
`REPLACE` value. `hosts` may be left empty (`hosts = []`) if you provision
hosts elsewhere.

```hcl
aws_region  = "us-east-1"
bucket_name = "REPLACE-unique-fudge-bucket"
project     = "REPLACE-project-name"
env         = "production"

# Optional bucket-wide default retention. Leave null and apply evidence-only
# retention to runs/ and drills/ out of band so locks/, state/, and probes/
# remain deletable.
# object_lock_default_retention = { mode = "GOVERNANCE", days = 30 }

uncloud_version = "0.22.0"

hosts = [
  {
    name          = "prod-1"
    role          = "coordinator"
    ami           = "ami-REPLACE"
    instance_type = "t3.small"
    subnet_id     = "subnet-REPLACE"
  },
  {
    name          = "prod-2"
    role          = "peer"
    ami           = "ami-REPLACE"
    instance_type = "t3.small"
    subnet_id     = "subnet-REPLACE"
  },
  {
    name          = "drill-1"
    role          = "drill"
    ami           = "ami-REPLACE"
    instance_type = "t3.small"
    subnet_id     = "subnet-REPLACE"
  },
  {
    name          = "staging-1"
    role          = "live-target"
    ami           = "ami-REPLACE"
    instance_type = "t3.small"
    subnet_id     = "subnet-REPLACE"
  },
]

# security_group_ids = ["sg-REPLACE"]
# key_name           = "REPLACE-key-pair"
```

The cloud-init template (`cloud-init.yaml.tftpl`) installs Docker and Uncloud
via `https://get.uncloud.run/install.sh` pinned to `uncloud_version`. The role
is recorded at `/etc/fudgedr/host-role` for operator inventory; it does not
configure fudgedr itself. Follow `fudgectl scaffold`, `fudgectl config validate`,
and `fudgectl init --allow-tofu`/`sync` after hosts are reachable.

## 3. Plan and apply

```sh
tofu init          # or: terraform init
tofu plan  -var-file=example.tfvars
tofu apply -var-file=example.tfvars
```

Create access keys out of band and put them only in your `0600` operator
`env.<env>.sh` (never commit them):

```sh
aws iam create-access-key --user-name REPLACE-project-production-coordinator
aws iam create-access-key --user-name REPLACE-project-production-peer
aws iam create-access-key --user-name REPLACE-project-production-drill
aws iam create-access-key --user-name REPLACE-project-production-live-target
```

Map the keys to the fudgedr operator secret keys (see
`docs/reference-env.md`):

- coordinator: `FUDGE_S3_WRITE_ACCESS_KEY_ID` / `FUDGE_S3_WRITE_SECRET_ACCESS_KEY`
- peer: `FUDGE_S3_PEER_ACCESS_KEY_ID` / `FUDGE_S3_PEER_SECRET_ACCESS_KEY`
- drill: `FUDGE_S3_READONLY_ACCESS_KEY_ID` / `FUDGE_S3_READONLY_SECRET_ACCESS_KEY`
- live-target: `FUDGE_S3_ACCESS_KEY_ID` / `FUDGE_S3_SECRET_ACCESS_KEY`

## Notes

- Object Lock requires bucket creation with `object_lock_enabled = true`;
  Versioning is enabled separately and must stay enabled.
- The IAM policies are prefix-scoped to `<project>/<env>/`; do not widen them
  to bucket-wide access or unscoped `ListBucket`.
- S3-compatible providers other than AWS (Cloudflare R2, Backblaze B2, MinIO,
  Hetzner) need provider-specific policy syntax; see
  `e2e/iac/common/iam/README.md` and `spec/requirements/storage.md`.
- `tofu`/`terraform` binaries are not required to use the fudgedr IaC shell
  wrappers (`e2e/iac/common/{deploy,recover,recover-jq}.sh`); this example is
  an optional reference module.
