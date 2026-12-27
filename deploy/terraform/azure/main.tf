# SPDX-License-Identifier: Apache-2.0
# Azure Private Link Dark-Port Module for Backwrite Gateway
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 3.100"
    }
  }
}

variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "nat_subnet_id" { type = string }
variable "load_balancer_frontend_ip_configuration_ids" { type = list(string) }

resource "azurerm_private_link_service" "backwrite_pls" {
  name                = "backwrite-darkport-pls"
  location            = var.location
  resource_group_name = var.resource_group_name

  load_balancer_frontend_ip_configuration_ids = var.load_balancer_frontend_ip_configuration_ids

  nat_ip_configuration {
    name      = "primary"
    subnet_id = var.nat_subnet_id
    primary   = true
  }
}

output "private_link_service_alias" {
  value = azurerm_private_link_service.backwrite_pls.alias
}
