#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./scripts/provision-keyvault.sh <resource-group> <location> <keyvault-name> <app-name>
#
# This script creates:
# - Resource group
# - Key Vault
# - RSA key for Always Encrypted
# - App registration + client secret
# - Key Vault access policy for key operations
#
# Outputs the environment variables needed by integration tests.

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 <resource-group> <location> <keyvault-name> <app-name>" >&2
  exit 1
fi

RG="$1"
LOCATION="$2"
KV_NAME="$3"
APP_NAME="$4"

echo "Creating resource group..."
az group create --name "$RG" --location "$LOCATION" 1>/dev/null

echo "Creating Key Vault..."
az keyvault create --name "$KV_NAME" --resource-group "$RG" --location "$LOCATION" 1>/dev/null

echo "Creating RSA key for Always Encrypted..."
KEY_NAME="always-encrypted-key"
KEY_ID=$(az keyvault key create \
  --vault-name "$KV_NAME" \
  --name "$KEY_NAME" \
  --kty RSA \
  --size 2048 \
  --query key.kid -o tsv)

echo "Creating app registration + client secret..."
APP_ID=$(az ad app create --display-name "$APP_NAME" --query appId -o tsv)
SP_ID=$(az ad sp create --id "$APP_ID" --query id -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)
CLIENT_SECRET=$(az ad app credential reset --id "$APP_ID" --query password -o tsv)

echo "Setting Key Vault access policy for key, secret, and certificate operations..."
az keyvault set-policy \
  --name "$KV_NAME" \
  --spn "$APP_ID" \
  --key-permissions get list wrapKey unwrapKey encrypt decrypt \
  --secret-permissions get list set delete purge \
  --certificate-permissions get list create delete purge 1>/dev/null

echo ""
echo "Export these environment variables:"
echo "export RUN_INTEGRATION_TESTS=true"
echo "export AZURE_TENANT_ID=$TENANT_ID"
echo "export AZURE_CLIENT_ID=$APP_ID"
echo "export AZURE_CLIENT_SECRET=$CLIENT_SECRET"
echo "export AZURE_KEYVAULT_KEY_ID=$KEY_ID"
echo "export AZURE_KEYVAULT_NAME=$KV_NAME"
