# SPDX-License-Identifier: Apache-2.0
# AWS Dark-Port VPC Module for Backwrite Gateway (PrivateLink, zero public DB ports)
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "vpc_id" { type = string }
variable "private_subnet_ids" { type = list(string) }
variable "allowed_cidr_blocks" { type = list(string) }

resource "aws_security_group" "backwrite_gateway" {
  name        = "backwrite-darkport-gateway"
  description = "Private-only ingress to Backwrite TLS gateway (zero public exposure)"
  vpc_id      = var.vpc_id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidr_blocks
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = var.allowed_cidr_blocks
  }
}

resource "aws_lb" "backwrite_nlb" {
  name               = "backwrite-internal-nlb"
  internal           = true
  load_balancer_type = "network"
  subnets            = var.private_subnet_ids
}

resource "aws_vpc_endpoint_service" "backwrite_privatelink" {
  acceptance_required        = true
  network_load_balancer_arns = [aws_lb.backwrite_nlb.arn]
}

output "privatelink_service_name" {
  value = aws_vpc_endpoint_service.backwrite_privatelink.service_name
}
