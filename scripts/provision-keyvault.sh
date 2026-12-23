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
# - Key Vault access policy for key, secret and certificate operations
#
# Writes the environment variables needed by integration tests, including the client secret,
# to ENV_FILE (default: .env, which is git-ignored).
#
# Optional variables: SUBSCRIPTION (default: the active one), ENV_FILE, SECRET_VALID_DAYS (default: 30).

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 <resource-group> <location> <keyvault-name> <app-name>" >&2
  exit 1
fi

RG="$1"
LOCATION="$2"
KV_NAME="$3"
APP_NAME="$4"
ENV_FILE="${ENV_FILE:-.env}"
SECRET_VALID_DAYS="${SECRET_VALID_DAYS:-30}"

if [[ -e "$ENV_FILE" ]]; then
  echo "$ENV_FILE already exists. Move it or set ENV_FILE." >&2
  exit 1
fi

SUBSCRIPTION="${SUBSCRIPTION:-$(az account show --query id -o tsv)}"
# GNU date first, then BSD/macOS.
END_DATE=$(date -u -d "+${SECRET_VALID_DAYS} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -v "+${SECRET_VALID_DAYS}d" +%Y-%m-%dT%H:%M:%SZ)

echo "Registering the Key Vault resource provider..."
az provider register --namespace Microsoft.KeyVault --subscription "$SUBSCRIPTION" --wait 1>/dev/null

# Only what this run creates is listed for removal at the end.
CLEANUP=()

echo "Creating/Updating Resource group..."
RG_EXISTED=$(az group exists --name "$RG" --subscription "$SUBSCRIPTION" | tr -d '\r')
az group create --name "$RG" --location "$LOCATION" --subscription "$SUBSCRIPTION" 1>/dev/null

echo "Ensuring Key Vault exists..."
if ! az keyvault show --name "$KV_NAME" --resource-group "$RG" --subscription "$SUBSCRIPTION" &>/dev/null; then
  echo "Creating Key Vault..."
  # Azure creates vaults with RBAC by default, which ignores access policies. Policies are used here
  # because they apply immediately and are scoped to this vault only.
  az keyvault create --name "$KV_NAME" --resource-group "$RG" --location "$LOCATION" \
    --enable-rbac-authorization false --retention-days 7 --subscription "$SUBSCRIPTION" 1>/dev/null
  if [[ "$RG_EXISTED" == "true" ]]; then
    CLEANUP+=("az keyvault delete --name $KV_NAME --subscription $SUBSCRIPTION")
  else
    CLEANUP+=("az group delete --name $RG --subscription $SUBSCRIPTION")
  fi
  CLEANUP+=("az keyvault purge --name $KV_NAME --subscription $SUBSCRIPTION")
else
  echo "Key Vault '$KV_NAME' already exists. Skipping creation."
fi

echo "Creating RSA key for Always Encrypted..."
KEY_NAME="always-encrypted-key"
KEY_ID=$(az keyvault key create \
  --vault-name "$KV_NAME" \
  --name "$KEY_NAME" \
  --ops wrapKey unwrapKey sign verify \
  --kty RSA \
  --size 2048 \
  --subscription "$SUBSCRIPTION" \
  --query key.kid -o tsv)

echo "Creating/Updating app registration..."
# Exact match: --display-name also returns every app whose name starts with the given text.
APP_IDS=$(az ad app list --filter "displayName eq '${APP_NAME//\'/\'\'}'" --query "[].appId" -o tsv | tr -d '\r')
if [[ "$APP_IDS" == *$'\n'* ]]; then
  echo "Several app registrations are named '$APP_NAME'. Use a different name." >&2
  exit 1
fi
APP_ID="$APP_IDS"
if [[ -z "$APP_ID" ]]; then
  echo "Creating app registration..."
  APP_ID=$(az ad app create --display-name "$APP_NAME" --query appId -o tsv)
  echo "Creating service principal..."
  az ad sp create --id "$APP_ID" 1>/dev/null
  CLEANUP+=("az ad app delete --id $APP_ID")
else
  echo "App registration '$APP_NAME' already exists (AppId: $APP_ID)."
fi

TENANT_ID=$(az account show --subscription "$SUBSCRIPTION" --query tenantId -o tsv)
echo "Adding a client secret..."
# --append keeps the credentials an existing app already has.
CLIENT_SECRET=$(az ad app credential reset --id "$APP_ID" --append --end-date "$END_DATE" \
  --query password -o tsv --only-show-errors)

# Always Encrypted also signs and verifies the column encryption key.
SP_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv)
echo "Setting Key Vault access policy for key, secret, and certificate operations..."
az keyvault set-policy \
  --name "$KV_NAME" \
  --subscription "$SUBSCRIPTION" \
  --object-id "$SP_ID" \
  --key-permissions get wrapKey unwrapKey sign verify \
  --secret-permissions get list set delete purge \
  --certificate-permissions get list create delete purge 1>/dev/null

(
  umask 077
  cat > "$ENV_FILE" <<EOF
RUN_INTEGRATION_TESTS=true
AZURE_TENANT_ID=$TENANT_ID
AZURE_CLIENT_ID=$APP_ID
AZURE_CLIENT_SECRET=$CLIENT_SECRET
AZURE_KEYVAULT_KEY_ID=$KEY_ID
AZURE_KEYVAULT_NAME=$KV_NAME
EOF
)

echo ""
echo "Settings, including the client secret, were written to $ENV_FILE"
if [[ ${#CLEANUP[@]} -gt 0 ]]; then
  echo "To remove what this run created:"
  printf '  %s\n' "${CLEANUP[@]}"
fi
