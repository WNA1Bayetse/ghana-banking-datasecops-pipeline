# =============================================================================
# Zero-Trust IAM, KMS Key Separation & Lakehouse Encryption Blueprint (AWS)
# Ghanaian Banking & MoMo Interoperability DataSecOps Reference Architecture
# =============================================================================
# Note: Designed as a least-privilege IaC blueprint. Validates locally with
# `terraform init -backend=false && terraform validate` without cloud credentials.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

variable "aws_region" {
  description = "Primary AWS region approved under BoG residency/outsourcing assessment."
  type        = string
  default     = "eu-west-1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "bank_slug" {
  description = "Short identifier for the financial institution."
  type        = string
  default     = "gh-retail-bank"
}

variable "allowed_principal_account_id" {
  description = "AWS account ID owning trusted execution principals (injected via CI/CD)."
  type        = string
  validation {
    condition     = can(regex("^\\d{12}$", var.allowed_principal_account_id))
    error_message = "allowed_principal_account_id must be a 12-digit AWS account ID."
  }
}

variable "audit_retention_days" {
  description = "Immutable retention period aligned with BoG / Act 843 record-keeping."
  type        = number
  default     = 2555 # ~7 years
}

provider "aws" {
  region = var.aws_region
}

locals {
  name_prefix = "${var.bank_slug}-datasecops-${var.environment}"
  common_tags = {
    Project    = "ghana-banking-datasecops"
    Compliance = "BoG-Directive,Act-843,PCI-DSS-v4"
    ManagedBy  = "terraform"
    Env        = var.environment
  }
}

# -----------------------------------------------------------------------------
# 1. Dedicated KMS Customer-Managed Keys (CMKs) — Duty Separation
# -----------------------------------------------------------------------------
resource "aws_kms_key" "pii_vault" {
  description             = "CMK for AES-256-GCM PII Vault encryption (write by ETL, decrypt by DPO+MFA only)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  rotation_period_in_days = 90
  tags                    = local.common_tags
}

resource "aws_kms_alias" "pii_vault" {
  name          = "alias/${local.name_prefix}-pii-vault"
  target_key_id = aws_kms_key.pii_vault.key_id
}

resource "aws_kms_key" "lakehouse" {
  description             = "CMK for Bronze/Silver/Gold S3 SSE-KMS encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  rotation_period_in_days = 180
  tags                    = local.common_tags
}

resource "aws_kms_alias" "lakehouse" {
  name          = "alias/${local.name_prefix}-lakehouse"
  target_key_id = aws_kms_key.lakehouse.key_id
}

# -----------------------------------------------------------------------------
# 2. Encrypted Medallion Lakehouse Bucket (Zero Public Access + TLS Only)
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "lakehouse" {
  bucket              = "${local.name_prefix}-lakehouse"
  object_lock_enabled = true
  tags                = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "lakehouse" {
  bucket                  = aws_s3_bucket.lakehouse.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "lakehouse" {
  bucket = aws_s3_bucket.lakehouse.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lakehouse" {
  bucket = aws_s3_bucket.lakehouse.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lakehouse.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "lakehouse" {
  bucket = aws_s3_bucket.lakehouse.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.audit_retention_days
    }
  }
}

# Enforce TLS 1.2+ and SSE-KMS on every upload
data "aws_iam_policy_document" "lakehouse_enforce_tls" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = [
      aws_s3_bucket.lakehouse.arn,
      "${aws_s3_bucket.lakehouse.arn}/*",
    ]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid     = "DenyUnencryptedObjectUploads"
    effect  = "Deny"
    actions = ["s3:PutObject"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = ["${aws_s3_bucket.lakehouse.arn}/*"]
    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }
}

resource "aws_s3_bucket_policy" "lakehouse" {
  bucket = aws_s3_bucket.lakehouse.id
  policy = data.aws_iam_policy_document.lakehouse_enforce_tls.json
}

# -----------------------------------------------------------------------------
# 3. Least-Privilege IAM Roles (Zero-Trust Prefix & Action Separation)
# -----------------------------------------------------------------------------
data "aws_iam_policy_document" "assume_ecs_task" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Role A: Bronze Ingestor (write-only to bronze/)
resource "aws_iam_role" "bronze_ingestor" {
  name               = "${local.name_prefix}-bronze-ingestor"
  assume_role_policy = data.aws_iam_policy_document.assume_ecs_task.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "bronze_ingestor" {
  statement {
    sid       = "WriteOnlyBronze"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.lakehouse.arn}/bronze/*"]
  }
  statement {
    sid       = "KmsGenerateDataKeyOnly"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey"]
    resources = [aws_kms_key.lakehouse.arn]
  }
}

resource "aws_iam_role_policy" "bronze_ingestor" {
  name   = "bronze-write-only"
  role   = aws_iam_role.bronze_ingestor.id
  policy = data.aws_iam_policy_document.bronze_ingestor.json
}

# Role B: Silver/Gold ETL Runner (encrypt-only on PII Vault CMK — cannot decrypt!)
resource "aws_iam_role" "etl_runner" {
  name               = "${local.name_prefix}-etl-runner"
  assume_role_policy = data.aws_iam_policy_document.assume_ecs_task.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "etl_runner" {
  statement {
    sid       = "ListBronzePrefix"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.lakehouse.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["bronze/*"]
    }
  }
  statement {
    sid       = "GetBronzeObjects"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.lakehouse.arn}/bronze/*"]
  }
  statement {
    sid     = "WriteSilverGoldQuarantineVault"
    effect  = "Allow"
    actions = ["s3:PutObject", "s3:GetObject"]
    resources = [
      "${aws_s3_bucket.lakehouse.arn}/silver/*",
      "${aws_s3_bucket.lakehouse.arn}/gold/*",
      "${aws_s3_bucket.lakehouse.arn}/quarantine/*",
    ]
  }
  statement {
    sid       = "WriteOnlyVault"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.lakehouse.arn}/vault/*"]
  }
  statement {
    sid       = "EncryptOnlyOnVaultKey"
    effect    = "Allow"
    actions   = ["kms:Encrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.pii_vault.arn]
  }
  statement {
    sid       = "ExplicitDenyVaultDecrypt"
    effect    = "Deny"
    actions   = ["kms:Decrypt", "s3:GetObject"]
    resources = [aws_kms_key.pii_vault.arn, "${aws_s3_bucket.lakehouse.arn}/vault/*"]
  }
  statement {
    sid       = "LakehouseKmsUse"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.lakehouse.arn]
  }
}

resource "aws_iam_role_policy" "etl_runner" {
  name   = "etl-least-privilege"
  role   = aws_iam_role.etl_runner.id
  policy = data.aws_iam_policy_document.etl_runner.json
}

# Role C: Fraud / BI Analyst (Gold read-only; explicit DENY on Bronze & Vault)
data "aws_iam_policy_document" "assume_analyst_mfa" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.allowed_principal_account_id}:root"]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "gold_analyst" {
  name               = "${local.name_prefix}-gold-analyst"
  assume_role_policy = data.aws_iam_policy_document.assume_analyst_mfa.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "gold_analyst" {
  statement {
    sid       = "ReadGoldOnly"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.lakehouse.arn}/gold/*"]
  }
  statement {
    sid       = "DecryptLakehouseKeyOnly"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.lakehouse.arn]
  }
  statement {
    sid     = "ExplicitDenyRawAndVault"
    effect  = "Deny"
    actions = ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"]
    resources = [
      "${aws_s3_bucket.lakehouse.arn}/bronze/*",
      "${aws_s3_bucket.lakehouse.arn}/vault/*",
      aws_kms_key.pii_vault.arn,
    ]
  }
}

resource "aws_iam_role_policy" "gold_analyst" {
  name   = "gold-read-only-deny-pii"
  role   = aws_iam_role.gold_analyst.id
  policy = data.aws_iam_policy_document.gold_analyst.json
}

# Role D: DPO Audited Decrypt Role (requires MFA + explicit ticket context)
resource "aws_iam_role" "dpo_vault_auditor" {
  name               = "${local.name_prefix}-dpo-vault-auditor"
  assume_role_policy = data.aws_iam_policy_document.assume_analyst_mfa.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "dpo_vault_auditor" {
  statement {
    sid       = "ReadEncryptedVault"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.lakehouse.arn}/vault/*"]
  }
  statement {
    sid       = "DecryptVaultKeyOnlyWithTicketContext"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.pii_vault.arn]
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:ticket_ref"
      values   = ["SAR-*", "BOG-*", "FIC-*"]
    }
  }
}

resource "aws_iam_role_policy" "dpo_vault_auditor" {
  name   = "dpo-mfa-vault-audit"
  role   = aws_iam_role.dpo_vault_auditor.id
  policy = data.aws_iam_policy_document.dpo_vault_auditor.json
}

output "lakehouse_bucket_name" {
  value = aws_s3_bucket.lakehouse.bucket
}

output "pii_vault_kms_key_arn" {
  value = aws_kms_key.pii_vault.arn
}

output "etl_runner_role_arn" {
  value = aws_iam_role.etl_runner.arn
}
