param(
  [Parameter(Mandatory = $true)][string]$ResourceGroup,
  [Parameter(Mandatory = $true)][string]$Location,
  [Parameter(Mandatory = $true)][string]$KeyVaultName,
  [Parameter(Mandatory = $true)][string]$AppName,
  # Defaults to the active subscription of the Azure CLI.
  [string]$Subscription,
  # Receives the client secret. Keep it out of source control (.env is git-ignored).
  [string]$EnvFile = ".env",
  [int]$SecretValidDays = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Az {
  $output = & az @args
  if ($LASTEXITCODE -ne 0) { throw "az $($args[0..2] -join ' ') failed with exit code $LASTEXITCODE." }
  $output
}

if (Test-Path $EnvFile) { throw "$EnvFile already exists. Move it or pass another -EnvFile." }

if (-not $Subscription) { $Subscription = Invoke-Az account show --query id -o tsv }
$tenantId = Invoke-Az account show --subscription $Subscription --query tenantId -o tsv

Write-Host "Registering the Key Vault resource provider..."
Invoke-Az provider register --namespace Microsoft.KeyVault --subscription $Subscription --wait | Out-Null

Write-Host "Creating resource group..."
$groupExisted = (Invoke-Az group exists --name $ResourceGroup --subscription $Subscription) -eq "true"
Invoke-Az group create --name $ResourceGroup --location $Location --subscription $Subscription | Out-Null

# Azure creates vaults with RBAC by default, which ignores access policies. Policies are used here because
# they apply immediately and are scoped to this vault only.
Write-Host "Creating Key Vault..."
Invoke-Az keyvault create --name $KeyVaultName --resource-group $ResourceGroup --location $Location `
  --enable-rbac-authorization false --retention-days 7 --subscription $Subscription | Out-Null

Write-Host "Creating RSA key for Always Encrypted..."
$keyId = Invoke-Az keyvault key create --vault-name $KeyVaultName --name "always-encrypted-key" `
  --kty RSA --size 2048 --subscription $Subscription --query key.kid -o tsv

Write-Host "Creating app registration..."
$appId = Invoke-Az ad app create --display-name $AppName --query appId -o tsv
$spId = Invoke-Az ad sp create --id $appId --query id -o tsv

# Always Encrypted also signs and verifies the column encryption key.
Write-Host "Setting Key Vault access policy for key, secret, and certificate operations..."
Invoke-Az keyvault set-policy --name $KeyVaultName --object-id $spId `
  --key-permissions get wrapKey unwrapKey sign verify `
  --secret-permissions get list set delete purge `
  --certificate-permissions get list create delete purge `
  --subscription $Subscription | Out-Null

Write-Host "Creating client secret (valid for $SecretValidDays days)..."
$endDate = (Get-Date).ToUniversalTime().AddDays($SecretValidDays).ToString("yyyy-MM-ddTHH:mm:ssZ")
$clientSecret = Invoke-Az ad app credential reset --id $appId --end-date $endDate --query password -o tsv --only-show-errors

# LF endings, so run-tests.sh can load the file too.
$lines = @(
  "RUN_INTEGRATION_TESTS=true"
  "AZURE_TENANT_ID=$tenantId"
  "AZURE_CLIENT_ID=$appId"
  "AZURE_CLIENT_SECRET=$clientSecret"
  "AZURE_KEYVAULT_KEY_ID=$keyId"
  "AZURE_KEYVAULT_NAME=$KeyVaultName"
)
$envPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EnvFile)
[System.IO.File]::WriteAllText($envPath, ($lines -join "`n") + "`n")

Write-Host ""
Write-Host "Settings, including the client secret, were written to $envPath"
Write-Host "To remove what this run created:"
if ($groupExisted) {
  Write-Host "  az keyvault delete --name $KeyVaultName --subscription $Subscription"
} else {
  Write-Host "  az group delete --name $ResourceGroup --subscription $Subscription"
}
Write-Host "  az keyvault purge --name $KeyVaultName --subscription $Subscription"
Write-Host "  az ad app delete --id $appId"
