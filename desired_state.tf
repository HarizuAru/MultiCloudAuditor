# desired_state.tf
# Terraform configuration establishing baseline security expectations

# 1. Desired Secure State for AWS S3
resource "aws_s3_bucket" "secure_baseline_bucket" {
  bucket = "gridoptima-secure-telemetry-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "encryption_baseline" {
  bucket = aws_s3_bucket.secure_baseline_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "public_access_block_baseline" {
  bucket                  = aws_s3_bucket.secure_baseline_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "versioning_baseline" {
  bucket = aws_s3_bucket.secure_baseline_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}

# 2. Desired Secure State for Azure Storage Container
resource "azurerm_storage_account" "secure_storage" {
  name                     = "gridoptmasecurestorage"
  resource_group_name      = "GridRG"
  location                 = "Southeast Asia"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_storage_container" "secure_container" {
  name                  = "gridoptima-confidential-logs"
  storage_account_name  = azurerm_storage_account.secure_storage.name
  container_access_type = "private" # Desired state: No public access
}
