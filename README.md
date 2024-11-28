# Azure Secure Access

Azure Secure Access is a C# project that provides secure access to Azure Key Vault secrets and encryption using Azure Key Vault. It includes providers for retrieving secrets, managing credentials, and handling encryption.

## Features

- Retrieve secrets from Azure Key Vault
- Manage Azure Key Vault credentials using client secrets or certificates
- Register Azure Key Vault provider for SQL Server Always Encrypted
- Load X509 certificates from file or certificate store

## Getting Started

### Prerequisites

- .NET 9.0 or later
- Azure Key Vault
- Azure Active Directory application with appropriate permissions

### Usage

#### Retrieving Secrets

Use the `KeyVaultSecretProvider` to retrieve secrets from Azure Key Vault:

```csharp
var credentialProvider = new ClientSecretCredentialProvider(tenantId, clientId, clientSecret);
var secretProvider = new KeyVaultSecretProvider(keyVaultName, credentialProvider.GetCredential());

string secretValue = await secretProvider.GetSecretValueAsync("MySecret");
```

