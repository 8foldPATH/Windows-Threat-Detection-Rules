#!/usr/bin/env bash
# lab/azure/deploy-win02.sh
# Deploys wtdl-win02, a temporary second VM used only by WTD-015 (remote logons). It plays
# the attacker's machine: it logs on to wtdl-win01 over the private network, so wtdl-win01's
# logs show a private source address (10.0.0.x) rather than the analyst's home IP.
# It has no extra logging; all the evidence is collected on wtdl-win01.
#
# Run from Azure Cloud Shell (Bash):  bash deploy-win02.sh <your-public-ip>
# Get your public IP on your own machine, not in Cloud Shell:  curl -s https://api.ipify.org
# Delete it when WTD-015 is done:  az vm delete --resource-group rg-wtdl --name wtdl-win02 --yes
#   (then delete its disk, network card, public IP and firewall; see the WTD-015 README)
set -euo pipefail

MY_IP="${1:?Usage: bash deploy-win02.sh <your-public-ip>}"

RG="rg-wtdl"
VM_LOCATION="swedencentral"    # must match wtdl-win01's network
VM="wtdl-win02"
SIZE="Standard_D2as_v5"        # same as wtdl-win01; the free trial's 4-vCPU limit fits exactly two
ADMIN_USER="labadmin2"         # a different name from wtdl-win01's admin, to avoid confusion
IMAGE="MicrosoftWindowsServer:WindowsServer:2025-datacenter-g2:latest"
VNET="wtdl-win01VNET"          # created with wtdl-win01; both VMs share one subnet
SUBNET="wtdl-win01Subnet"
SHUTDOWN_UTC="2200"

read -rs -p "wtdl-win02 admin password (12+ chars, 3 of: upper, lower, digit, symbol): " ADMIN_PASS; echo

# --nsg-rule NONE: create the firewall with no inbound rules; RDP is opened to one IP below.
az vm create \
  --resource-group "$RG" --location "$VM_LOCATION" --name "$VM" \
  --image "$IMAGE" --size "$SIZE" \
  --admin-username "$ADMIN_USER" --admin-password "$ADMIN_PASS" \
  --vnet-name "$VNET" --subnet "$SUBNET" \
  --storage-sku StandardSSD_LRS --public-ip-sku Standard \
  --nsg-rule NONE --tags project=wtdl --output table

unset ADMIN_PASS

az network nsg rule create \
  --resource-group "$RG" --nsg-name "${VM}NSG" --name Allow-RDP-MyIP \
  --priority 1000 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$MY_IP" --destination-port-ranges 3389 --output table

az vm auto-shutdown --resource-group "$RG" --name "$VM" \
  --location "$VM_LOCATION" --time "$SHUTDOWN_UTC" --output none

az vm show -d --resource-group "$RG" --name "$VM" \
  --query "{state:powerState, privateIp:privateIps, size:hardwareProfile.vmSize}" --output table
