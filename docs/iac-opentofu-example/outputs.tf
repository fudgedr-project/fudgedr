output "bucket_name" {
  description = "S3 bucket configured in [s3].bucket."
  value       = aws_s3_bucket.fudge.bucket
}

output "bucket_arn" {
  description = "ARN of the fudgedr S3 bucket."
  value       = aws_s3_bucket.fudge.arn
}

output "iam_user_names" {
  description = "IAM user per fudgedr role; create access keys out of band and store them only in env.<env>.sh."
  value       = { for role, user in aws_iam_user.role : role => user.name }
}

output "iam_policy_arns" {
  description = "Managed policy ARN per fudgedr role."
  value       = { for role, policy in aws_iam_policy.role : role => policy.arn }
}

output "host_instance_ids" {
  description = "Optional EC2 host instance IDs keyed by host name."
  value       = { for name, instance in aws_instance.host : name => instance.id }
}

output "host_public_ips" {
  description = "Optional EC2 host public IPs keyed by host name."
  value       = { for name, instance in aws_instance.host : name => instance.public_ip }
}
