# Terraform 클라우드 취약점 샘플

# [취약] S3 버킷 퍼블릭 공개 — ULTRA-CLOUD-001
resource "aws_s3_bucket" "data_bucket" {
  bucket = "my-data-bucket"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.data_bucket.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# [취약] RDS 퍼블릭 접근 — ULTRA-IaC-002
resource "aws_db_instance" "database" {
  identifier           = "mydb"
  instance_class       = "db.t3.micro"
  publicly_accessible  = true
  username             = "admin"
  password             = "Admin1234!"
}
