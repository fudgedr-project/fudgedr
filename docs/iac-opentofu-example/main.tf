locals {
  roles = ["coordinator", "peer", "drill", "live-target"]
  policies = {
    for role in local.roles : role => jsondecode(file("${path.module}/policies/${role}.json"))
  }
  hosts_by_name = { for host in var.hosts : host.name => host }
  tags = {
    Project     = var.project
    Environment = var.env
    ManagedBy   = "opentofu"
  }
}

# Single bucket per project/env (CFG-017, ADR-0014). Versioning and Object
# Lock capability protect evidence prefixes; retention is left to the operator
# so locks/, state/, and probes/ remain deletable (STO-016, STO-017, STO-022).
resource "aws_s3_bucket" "fudge" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = local.tags
}

resource "aws_s3_bucket_versioning" "fudge" {
  bucket = aws_s3_bucket.fudge.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "fudge" {
  bucket     = aws_s3_bucket.fudge.id
  depends_on = [aws_s3_bucket_versioning.fudge]

  dynamic "rule" {
    for_each = var.object_lock_default_retention == null ? [] : [var.object_lock_default_retention]
    content {
      default_retention {
        mode = rule.value.mode
        days = rule.value.days
      }
    }
  }
}

resource "aws_s3_bucket_public_access_block" "fudge" {
  bucket                  = aws_s3_bucket.fudge.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# One IAM user and managed policy per fudgedr role. The policy JSON files are
# generated from `fudgectl iam policy --role <role>` (see README.md); the
# access keys are deliberately not managed here so secrets never land in
# Terraform state.
resource "aws_iam_policy" "role" {
  for_each    = local.policies
  name        = "${var.project}-${var.env}-${each.key}"
  description = "fudgedr ${each.key} prefix-scoped S3 policy for ${var.project}/${var.env}"
  policy      = jsonencode(each.value)
  tags        = local.tags
}

resource "aws_iam_user" "role" {
  for_each = local.policies
  name     = "${var.project}-${var.env}-${each.key}"
  tags     = local.tags
}

resource "aws_iam_user_policy_attachment" "role" {
  for_each   = local.policies
  user       = aws_iam_user.role[each.key].name
  policy_arn = aws_iam_policy.role[each.key].arn
}

# Optional hosts bootstrapped with Docker and the Uncloud daemon. fudgectl
# itself never installs Docker; the cloud-init template runs the pinned
# Uncloud installer, which installs Docker, uncloudd, and the systemd units.
resource "aws_instance" "host" {
  for_each = local.hosts_by_name

  ami                         = each.value.ami
  instance_type               = each.value.instance_type
  subnet_id                   = each.value.subnet_id
  vpc_security_group_ids      = var.security_group_ids
  associate_public_ip_address = each.value.associate_public_ip_address
  key_name                    = var.key_name

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname        = each.value.name
    role            = each.value.role
    uncloud_version = var.uncloud_version
  })
  user_data_replace_on_change = true

  tags = merge(local.tags, {
    Name      = each.value.name
    FudgeRole = each.value.role
  })
}
