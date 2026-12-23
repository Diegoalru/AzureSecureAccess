# Azure Secure Access

A modern .NET library for secure access to Azure Key Vault secrets, certificates, and encryption. Simplifies connecting
to SQL Server databases using **Always Encrypted** with Azure Key Vault as the key store.

---

## ✨ Features

- **Secrets Management**: Retrieve and cache secrets from Azure Key Vault
- **Flexible Authentication**: Client Secret, Certificate, Managed Identity, or DefaultAzureCredential
- **SQL Server Always Encrypted**: First-class support with fluent builder API
- **Certificate Providers**: Load X509 certificates from file, OS store, or Key Vault
- **Performance**: Built-in caching to reduce API calls and latency
- **Clean Architecture**: Domain-driven namespaces for intuitive discovery
- **Resilience**: Built-in retry policies for Azure services using Polly
- **Observability**: Structured logging with `ILogger<T>` across all providers (no secret values exposed)

---

## 📦 Installation

```bash
dotnet add package AzureSecureAccess
```

---

## 🚀 Quick Start

### 1. Authentication

Choose the authentication method that fits your scenario:

```csharp
using AzureSecureAccess.Authentication;

// Client Secret (for service principals)
var credential = new ClientSecretCredentialProvider(tenantId, clientId, clientSecret);

// Certificate-based authentication
var credential = new CertificateCredentialProvider(tenantId, clientId, certificate);

// Managed Identity (Azure-hosted: App Service, AKS, VMs)
var credential = new ManagedIdentityCredentialProvider(); // System-assigned
var credential = new ManagedIdentityCredentialProvider(
    ManagedIdentityId.FromUserAssignedClientId("client-id")); // User-assigned

// DefaultAzureCredential (tries multiple methods automatically)
var credential = new DefaultCredentialProvider();
```

### 2. Retrieving Secrets

```csharp
using AzureSecureAccess.Secrets;

var secretProvider = new KeyVaultSecretProvider("my-keyvault", credential.GetCredential());

// Get the latest version of a secret
string apiKey = await secretProvider.GetSecretValueAsync("ApiKey");

// Get a specific version
string oldKey = await secretProvider.GetSecretVersionValueAsync("ApiKey", "abc123version");
```

#### With Caching (reduces API calls)

```csharp
var baseProvider = new KeyVaultSecretProvider("my-keyvault", credential.GetCredential());
using var cachedProvider = new CachedSecretProvider(baseProvider, TimeSpan.FromMinutes(30));

// First call hits Key Vault, subsequent calls use cache for 30 minutes
string secret = await cachedProvider.GetSecretValueAsync("ApiKey");
```

### 3. Working with Certificates

```csharp
using AzureSecureAccess.Certificates;

// From local file
var localProvider = LocalCertificateProvider.FromFile("/path/to/cert.pfx");
var cert = localProvider.GetCertificate();

// From OS certificate store (by thumbprint)
var storeProvider = LocalCertificateProvider.FromStore("ABC123THUMBPRINT");
var cert = storeProvider.GetCertificate();

// From Azure Key Vault
var kvCertProvider = new KeyVaultCertificateProvider("my-keyvault", credential.GetCredential());
var certWithPrivateKey = await kvCertProvider.GetCertificateAsync("MyCertificate");
```

Notes:
- PEM secrets (`application/x-pem-file`) load with their private key on every supported framework. If the certificate is not exportable, Key Vault omits the key and only the public certificate is returned.

### 4. SQL Server with Always Encrypted

#### Basic Usage

```csharp
using AzureSecureAccess.SqlServer;

var credential = new DefaultCredentialProvider();

AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential.GetCredential());

using var connection = new SqlConnection(
    "Server=myserver.database.windows.net;Database=MyDB;Column Encryption Setting=Enabled;");
await connection.OpenAsync();

// Encrypted columns are automatically decrypted!
```

#### Advanced: Fluent Builder with Key Vault Secrets

```csharp
using AzureSecureAccess.SqlServer;

// Connection string stored directly
var connection = new SecureConnectionBuilder()
    .WithCredential(new ManagedIdentityCredentialProvider())
    .WithConnectionString("Server=...;Column Encryption Setting=Enabled;")
    .Build(); // OK for local connection strings

// Connection string stored in Key Vault (with caching)
// Keep the builder (e.g. as a singleton): the cache lives in it, not in each connection
var builder = new SecureConnectionBuilder()
    .WithCredential(new DefaultCredentialProvider())
    .WithConnectionStringFromKeyVault("my-keyvault", "SqlConnectionString")
    .WithCaching(TimeSpan.FromMinutes(45)); // Cache the connection string

await using var connection = await builder.BuildAsync(); // Required for Key Vault to avoid deadlocks
await connection.OpenAsync();
```

> A new `SecureConnectionBuilder` starts with an empty cache. After rotating the secret, the old value may be used until the cache expires.

### 5. Dependency Injection

```csharp
builder.Services.AddSingleton<ICredentialProvider>(_ => new ManagedIdentityCredentialProvider()); // Optional
builder.Services.AddAzureSecureAccess(options =>
{
    options.KeyVaultName = "my-keyvault"; // or options.VaultUri
    options.SecretCacheDuration = TimeSpan.FromMinutes(30);
});

public class MyService(ISecretReader secrets, ICertificateProvider certificates) { /* ... */ }
```

- `ISecretReader` caches secrets (disable it with `EnableSecretCaching = false`); `ISecretManager` always goes to Key Vault.
- Writing through `ISecretManager` does not refresh a value already cached by `ISecretReader`.
- Without your own `ICredentialProvider`, `DefaultCredentialProvider` is used.

### 6. Resilience and Error Handling

The library includes built-in resilience using **Polly** to handle transient errors (network issues, throttling) and provides domain-specific exceptions for fatal errors.

- **Automatic Retries**: Operations are retried up to 3 times on network failures, 408 (Timeout), 429 (Too Many Requests), and 5xx (Server Errors), honoring `Retry-After`.
- **Your own `SecretClient`**: `new KeyVaultSecretProvider(client)` relies on the client's `Retry` options. If you also pass a Polly pipeline, set `Retry.MaxRetries = 0` on the client; otherwise both layers multiply.
- **Cancellation**: Async operations accept a `CancellationToken`. Cancelling throws `OperationCanceledException`, never a wrapped exception.
- **Specific Exceptions**:
    - `KeyVaultSecretNotFoundException`: When a secret does not exist (404).
    - `KeyVaultCertificateNotFoundException`: When a certificate does not exist (404).
    - `KeyVaultAccessDeniedException`: When permissions are missing (403).
    - `KeyVaultOperationException`: For other Azure-related failures.

### 7. Observability and Diagnostics

All providers in the library support `ILogger<T>` for structured logging. You can pass your own logger or a `ILoggerFactory` to the fluent builders.

#### Key Features:
- **Traceability**: Logs include Azure resource names (Key Vault URI, certificate names) but **never** the actual values of secrets or certificates.
- **Cache Insights**: `CachedSecretProvider` logs HIT/MISS events to help optimize cache durations.
- **Authentication Visibility**: Providers log which authentication method is being used (including Client ID and Tenant ID where applicable).

#### Example with SecureConnectionBuilder:

```csharp
var connection = await new SecureConnectionBuilder()
    .WithCredential(credential)
    .WithConnectionStringFromKeyVault("my-vault", "MySecret")
    .WithLoggerFactory(myLoggerFactory) // All internal operations will be logged
    .BuildAsync();
```

---

## 📚 API Reference

### Authentication Providers

| Provider                            | Use Case                           | Example                            |
|-------------------------------------|------------------------------------|------------------------------------|
| `ClientSecretCredentialProvider`    | Service principal with secret      | Dev/test environments              |
| `CertificateCredentialProvider`     | Service principal with certificate | High-security production           |
| `ManagedIdentityCredentialProvider` | Azure-hosted resources             | App Service, AKS, VMs, Functions   |
| `DefaultCredentialProvider`         | Automatic fallback chain           | Local dev + production flexibility |

### Secrets

| Class                    | Purpose                                                            |
|--------------------------|--------------------------------------------------------------------|
| `ISecretReader`          | Abstraction for secret retrieval (Read-only)                      |
| `ISecretManager`         | Abstraction for secret management (Read/Write/Delete)             |
| `KeyVaultSecretProvider` | Direct access to Azure Key Vault secrets                           |
| `CachedSecretProvider`   | Decorator that caches secrets in memory (implements `IDisposable`) |

### Certificates

| Class                         | Purpose                                                  |
|-------------------------------|----------------------------------------------------------|
| `ICertificateProvider`        | Abstraction for certificate retrieval                    |
| `LocalCertificateProvider`    | Load from file system or OS certificate store            |
| `KeyVaultCertificateProvider` | Download certificates (with private keys) from Key Vault |

### SQL Server

| Class                     | Purpose                                                                     |
|---------------------------|-----------------------------------------------------------------------------|
| `AlwaysEncryptedProvider` | Registers Azure Key Vault provider for Always Encrypted                     |
| `SecureConnectionBuilder` | Fluent API to build SQL connections with encryption + Key Vault integration |

---

## 🏗️ Architecture

The library is organized by **domain**, not technical layers:

```
AzureSecureAccess
├── Authentication/       ← How to authenticate with Azure
├── Secrets/             ← How to manage secrets
├── Certificates/        ← How to retrieve certificates
├── DependencyInjection/ ← How to register everything in a host
└── SqlServer/           ← How to connect to SQL Server with encryption
```

Each namespace answers a specific question:

- **`Authentication`**: *How do I prove I'm authorized?*
- **`Secrets`**: *Where are my configuration secrets?*
- **`Certificates`**: *Where are my X509 certificates?*
- **`SqlServer`**: *How do I connect securely to SQL Server?*

---

## 🔒 Security Best Practices

1. **Use Managed Identity in production** — Eliminates credential management
2. **Enable caching** — Reduces API calls but be mindful of secret rotation
3. **Use Always Encrypted** — Protects data at rest and in transit from DBAs
4. **Store connection strings in Key Vault** — Never hardcode credentials
5. **Apply the least privilege** — Grant only necessary Key Vault permissions

---

## 🧪 Testing

### Unit Tests (default)

```bash
dotnet test -f net8.0
```

### Integration Tests (Key Vault + Always Encrypted)

Integration tests only run when `RUN_INTEGRATION_TESTS=true` is set.

Required environment variables:

- `RUN_INTEGRATION_TESTS=true`
- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_KEYVAULT_KEY_ID`
- `AZURE_KEYVAULT_NAME` (required for Key Vault secret/certificate tests)
- `AZURE_TESTS_KEEP_DB=true` (optional, skips DB cleanup for debugging)

Alternative if you prefer to pass Key Vault name + key:

- `AZURE_KEYVAULT_NAME`
- `AZURE_KEY_NAME`
- `AZURE_KEY_VERSION`

Provision a Key Vault + RSA key + app registration:

- Bash: `./scripts/provision-keyvault.sh <resource-group> <location> <keyvault-name> <app-name>`
- PowerShell: `./scripts/provision-keyvault.ps1 -ResourceGroup <rg> -Location <loc> -KeyVaultName <kv> -AppName <app>`

Run integration tests:

```bash
RUN_INTEGRATION_TESTS=true dotnet test -f net8.0
```

### Releasing

GitHub Actions runs the unit tests on every push and pull request to `master`. To publish a version to NuGet.org, update
`Version` and `AssemblyVersion` in the project file, merge to `master`, and push a tag with the same number:

```bash
git tag 1.3.0
git push origin 1.3.0
```

### Azure Pipelines Variable Group

The pipeline expects a variable group named `AzureSecureAccess-Integration`.
Create it in Azure DevOps and add these variables:

- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_KEYVAULT_KEY_ID`
- `AZURE_KEYVAULT_NAME`
- `AZURE_TESTS_KEEP_DB` (optional)

Integration tests are off by default. To run them in the pipeline, set `RUN_INTEGRATION_TESTS` to `'true'` in
`azure-pipelines.yml`; the value there overrides one set in the variable group.

If you want a different group name, update `azure-pipelines.yml`.

## License

[MIT](LICENSE)
