param(
  [Parameter(Mandatory = $true)][string]$ResourceGroup,
  [Parameter(Mandatory = $true)][string]$Location,
  [Parameter(Mandatory = $true)][string]$KeyVaultName,
  [Parameter(Mandatory = $true)][string]$AppName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "Creating resource group..."
az group create --name $ResourceGroup --location $Location | Out-Null

Write-Host "Creating Key Vault..."
az keyvault create --name $KeyVaultName --resource-group $ResourceGroup --location $Location | Out-Null

Write-Host "Creating RSA key for Always Encrypted..."
$keyName = "always-encrypted-key"
$keyId = az keyvault key create `
  --vault-name $KeyVaultName `
  --name $keyName `
  --kty RSA `
  --size 2048 `
  --query key.kid -o tsv

Write-Host "Creating app registration + client secret..."
$appId = az ad app create --display-name $AppName --query appId -o tsv
$spId = az ad sp create --id $appId --query id -o tsv
$tenantId = az account show --query tenantId -o tsv
$clientSecret = az ad app credential reset --id $appId --query password -o tsv

Write-Host "Setting Key Vault access policy for key, secret, and certificate operations..."
az keyvault set-policy `
  --name $KeyVaultName `
  --spn $appId `
  --key-permissions get list wrapKey unwrapKey encrypt decrypt `
  --secret-permissions get list set delete purge `
  --certificate-permissions get list create delete purge | Out-Null

Write-Host ""
Write-Host "Export these environment variables:"
Write-Host "RUN_INTEGRATION_TESTS=true"
Write-Host "AZURE_TENANT_ID=$tenantId"
Write-Host "AZURE_CLIENT_ID=$appId"
Write-Host "AZURE_CLIENT_SECRET=$clientSecret"
Write-Host "AZURE_KEYVAULT_KEY_ID=$keyId"
Write-Host "AZURE_KEYVAULT_NAME=$KeyVaultName"
