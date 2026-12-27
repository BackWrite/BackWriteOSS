# SPDX-License-Identifier: Apache-2.0
# GCP Private Service Connect (PSC) Dark-Port Module for Backwrite Gateway
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0"
    }
  }
}

variable "project_id" { type = string }
variable "region" { type = string }
variable "network" { type = string }
variable "psc_nat_subnet" { type = string }
variable "target_service" { type = string }

resource "google_compute_service_attachment" "backwrite_psc" {
  project               = var.project_id
  region                = var.region
  name                  = "backwrite-darkport-psc"
  connection_preference = "ACCEPT_MANUAL"
  enable_proxy_protocol = false
  nat_subnets           = [var.psc_nat_subnet]
  target_service        = var.target_service
}

output "psc_service_attachment_uri" {
  value = google_compute_service_attachment.backwrite_psc.self_link
}
