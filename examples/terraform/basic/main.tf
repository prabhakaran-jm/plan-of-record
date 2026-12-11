terraform {
  required_version = ">= 1.5.0"
}

resource "terraform_data" "approved_change" {
  input = {
    environment = "development"
    operation   = "update-labels"
    owner       = "platform-team"
  }
}
