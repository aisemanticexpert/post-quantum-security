resource "aws_kms_key" "tokens" {
  description              = "Signs customer identity tokens"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}
resource "aws_kms_key" "data" {
  description              = "Encrypts the customer table"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
