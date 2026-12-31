variable "aws_region" {
  description = "AWS region for the S3 bucket and optional EC2 hosts."
  type        = string
  default     = "us-east-1"
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for the fudgedr repository and evidence."
  type        = string
}

variable "project" {
  description = "fudgedr [project].name; used as the IAM resource prefix."
  type        = string
}

variable "env" {
  description = "fudgedr environment name (production, staging, ...)."
  type        = string
  default     = "production"
}

variable "object_lock_default_retention" {
  description = "Optional bucket-wide S3 Object Lock default retention. Leave null so locks/, state/, and probes/ stay deletable and apply evidence-only retention to runs/ and drills/ out of band."
  type = object({
    mode = string
    days = number
  })
  default = null

  validation {
    condition     = try(contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_default_retention.mode), true)
    error_message = "object_lock_default_retention.mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "uncloud_version" {
  description = "Pinned Uncloud version installed by host cloud-init."
  type        = string
  default     = "0.22.0"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.uncloud_version))
    error_message = "uncloud_version must be a dotted numeric version such as 0.22.0."
  }
}

variable "hosts" {
  description = "Optional EC2 hosts to provision with Docker and Uncloud cloud-init."
  type = list(object({
    name                        = string
    role                        = string
    ami                         = string
    instance_type               = string
    subnet_id                   = string
    associate_public_ip_address = optional(bool, true)
  }))
  default = []

  validation {
    condition     = alltrue([for host in var.hosts : contains(["coordinator", "peer", "drill", "live-target"], host.role)])
    error_message = "Each host role must be coordinator, peer, drill, or live-target."
  }

  validation {
    condition     = alltrue([for host in var.hosts : can(regex("^[a-z0-9][a-z0-9-]*$", host.name))])
    error_message = "Each host name must be a lowercase DNS label."
  }
}

variable "security_group_ids" {
  description = "Security group IDs attached to optional EC2 hosts."
  type        = list(string)
  default     = []
}

variable "key_name" {
  description = "Optional EC2 key pair name for SSH access to provisioned hosts."
  type        = string
  default     = null
}
