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

echo "Creating/Updating Resource group..."
az group create --name "$RG" --location "$LOCATION" 1>/dev/null

echo "Ensuring Key Vault exists..."
if ! az keyvault show --name "$KV_NAME" --resource-group "$RG" &>/dev/null; then
  echo "Creating Key Vault..."
  az keyvault create --name "$KV_NAME" --resource-group "$RG" --location "$LOCATION" 1>/dev/null
else
  echo "Key Vault '$KV_NAME' already exists. Skipping creation."
fi

echo "Creating RSA key for Always Encrypted..."
KEY_NAME="always-encrypted-key"
KEY_ID=$(az keyvault key create \
  --vault-name "$KV_NAME" \
  --name "$KEY_NAME" \
  --ops encrypt decrypt wrapKey unwrapKey \
  --kty RSA \
  --size 2048 \
  --query key.kid -o tsv)

echo "Creating/Updating app registration..."
# Check if app already exists
APP_ID=$(az ad app list --display-name "$APP_NAME" --query "[0].appId" -o tsv)
if [[ -z "$APP_ID" ]]; then
  echo "Creating app registration..."
  APP_ID=$(az ad app create --display-name "$APP_NAME" --query appId -o tsv)
  echo "Creating service principal..."
  az ad sp create --id "$APP_ID" 1>/dev/null
else
  echo "App registration '$APP_NAME' already exists (AppId: $APP_ID)."
fi

TENANT_ID=$(az account show --query tenantId -o tsv)
echo "Resetting client secret..."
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
