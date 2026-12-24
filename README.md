# Azure Secure Access

[![NuGet](https://img.shields.io/nuget/v/AzureSecureAccess)](https://www.nuget.org/packages/AzureSecureAccess)
[![CI](https://github.com/Diegoalru/AzureSecureAccess/actions/workflows/ci.yml/badge.svg)](https://github.com/Diegoalru/AzureSecureAccess/actions/workflows/ci.yml)

Connect to SQL Server with **Always Encrypted** from .NET, keeping the connection string and the column master key
in **Azure Key Vault**.

The official SDKs cover each piece separately: identity, secrets, certificates and the Always Encrypted key store. This
library joins them, so one application can go from an Azure identity to an open, encrypted connection:

```csharp
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;

// Keep the builder (e.g. as a singleton): it holds the cached connection string and keys.
var builder = new SecureConnectionBuilder()
    .WithCredential(new DefaultCredentialProvider())
    .WithConnectionStringFromKeyVault("my-keyvault", "SqlConnectionString")
    .WithAlwaysEncrypted()
    .WithCaching();

await using var connection = await builder.OpenAsync();
// Encrypted columns are decrypted transparently. The column master key never leaves Key Vault.
```

In an application with dependency injection, [`AddSecureSqlConnection`](#5-dependency-injection) does the same.

Upgrading from 1.x? See [what changed](#-upgrading-from-1x).

### Try it

With Docker and the .NET 10 SDK, and no Azure account, [the demo](https://github.com/Diegoalru/AzureSecureAccess/tree/master/samples/AlwaysEncryptedDemo) shows what your application reads and what SQL Server actually stores:

```bash
git clone https://github.com/Diegoalru/AzureSecureAccess.git
cd AzureSecureAccess/samples/AlwaysEncryptedDemo
docker compose up --wait
dotnet run
docker compose down
```

[The sample API](https://github.com/Diegoalru/AzureSecureAccess/tree/master/samples/PatientsApi) is closer to a real application: ASP.NET Core, Entity Framework Core and managed identity.

---

## 🎯 When to use it

It fits when:

- Your SQL Server connection string holds a password or any other value you do not want in configuration files.
- You use Always Encrypted with the column master key in Key Vault.
- The same application also needs secrets or certificates from that vault.

The official packages are enough when:

- You only need secrets in your configuration: use `Azure.Extensions.AspNetCore.Configuration.Secrets`.
- You only need Key Vault clients in dependency injection: use `Microsoft.Extensions.Azure`.
- You connect to Azure SQL with a managed identity and without Always Encrypted: there is no secret to store.

---

## ✨ Features

- **SQL Server Always Encrypted**: Connections that get their connection string and keys from Key Vault, each with its own identity
- **Secrets**: Read, write and cache Key Vault secrets
- **Certificates**: Load X509 certificates with their private key from Key Vault, a file or the OS store
- **Authentication**: Client secret, certificate, managed identity or `DefaultAzureCredential`
- **Dependency injection**: `AddAzureSecureAccess` for secrets and certificates, `AddSecureSqlConnection` for ready-to-use connections
- **Resilience**: A single Polly retry layer that honors `Retry-After`, with specific exceptions
- **Observability**: Health checks, metrics and structured logging, never including secret values

Supports .NET 10 and 11. For .NET 8 or 9, use version 1.4.0.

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
using Azure.Identity; // ManagedIdentityId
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

**Choosing the duration.** The default is 45 minutes. Key Vault charges about $0.03 per 10,000 reads, so a longer one saves almost nothing, while a leaked secret you replace stays in use until the cache expires:

| Duration   | Reads per month, per secret and instance | Longest use of a replaced secret |
|------------|------------------------------------------|----------------------------------|
| 45 minutes | About 960                                | 45 minutes                       |
| 1 day      | About 30                                 | 24 hours                         |

Set it with `CachedSecretProvider`, `WithCaching(duration)` or `options.SecretCacheDuration`.

If a service rejects a cached secret, e.g. a rotated API key, call `cachedProvider.Remove("ApiKey")` and read it again.

**When Key Vault does not answer.** Once the cache expires, the application cannot connect until Key Vault is back. To keep using the last value for a limited time:

```csharp
options.SecretCacheOutageDuration = TimeSpan.FromHours(4); // In the builder: WithCaching(TimeSpan.FromMinutes(45), TimeSpan.FromHours(4))
```

- It is off by default, because a secret you replace during the outage may be used for that much longer. The value also stays in memory for that time.
- It only covers failures that may be gone later, such as no network or a 503. If Key Vault says that access was denied or that the secret does not exist, the value is forgotten. If Azure rejects the sign-in, it is not used.
- The application waits up to 10 seconds, writes a warning and uses the last value. Then it tries again every 30 seconds, when only one caller waits.
- It covers secrets, such as the connection string. Encryption keys have their own cache, in SqlClient's Key Vault provider, which this does not extend.
- It needs a value read before the outage: an application that starts during one has nothing to use.

You can pass your own `IMemoryCache` and share it between providers: entries are kept separate per vault.

### 3. Working with Certificates

```csharp
using AzureSecureAccess.Certificates;

// From local file
var localProvider = LocalCertificateProvider.FromFile("/path/to/cert.pfx");
var cert = localProvider.GetCertificate();

// Password-protected .pfx or .pem
var protectedProvider = LocalCertificateProvider.FromFile("/path/to/cert.pfx", password);

// From OS certificate store (by thumbprint)
var storeProvider = LocalCertificateProvider.FromStore("ABC123THUMBPRINT");
var cert = storeProvider.GetCertificate();

// From Azure Key Vault
var kvCertProvider = new KeyVaultCertificateProvider("my-keyvault", credential.GetCredential());
var certWithPrivateKey = await kvCertProvider.GetCertificateAsync("MyCertificate");
```

Notes:
- `FromFile` detects PKCS#12, PEM and DER from the file content. An encrypted PEM opened without a password returns only the public certificate.
- `FromStore` searches the current user's personal store. Services and IIS sites usually need `FromStore(thumbprint, StoreLocation.LocalMachine)`.
- PEM secrets (`application/x-pem-file`) load with their private key on every supported framework. If the certificate is not exportable, Key Vault omits the key and only the public certificate is returned.

### 4. SQL Server with Always Encrypted

```csharp
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;

// Connection string stored directly
var direct = new SecureConnectionBuilder()
    .WithCredential(new ManagedIdentityCredentialProvider())
    .WithConnectionString("Server=...;Database=...;")
    .WithAlwaysEncrypted();

await using var first = direct.Build();

// Connection string stored in Key Vault
var stored = new SecureConnectionBuilder()
    .WithCredential(new DefaultCredentialProvider())
    .WithConnectionStringFromKeyVault("my-keyvault", "SqlConnectionString")
    .WithAlwaysEncrypted()
    .WithCaching(TimeSpan.FromMinutes(45));

await using var second = await stored.OpenAsync(); // Or BuildAsync() for a closed connection
```

Notes:
- Each builder uses its own credential, so one application can read several databases with different identities.
- Keep and reuse the builder: the cached connection string and column encryption keys live in it. After rotating the secret, `OpenAsync()` recovers on its own; `BuildAsync()` may use the old value until the cache expires.
- `WithAlwaysEncrypted()` equals `Column Encryption Setting=Enabled`. Without it, the connection string decides.
- For other Azure clouds, pass the full address: `.WithConnectionStringFromKeyVault(new Uri("https://my-keyvault.vault.azure.cn/"), "SqlConnectionString")`. Set the `AZURE_AUTHORITY_HOST` environment variable too, so the identity signs in to that cloud.
- If you set both sources, the direct connection string wins and a warning is logged.
- Microsoft Entra ID works without installing another package. With `Server=...;Database=...;Authentication=Active Directory Default;` the connection string holds no password.

#### Preparing the database

The database needs its encryption keys before the first encrypted column. This returns the SQL that creates them from a Key Vault key:

```csharp
string sql = AlwaysEncryptedKeys.CreateScript(
    new DefaultCredentialProvider().GetCredential(),
    new Uri("https://my-keyvault.vault.azure.net/keys/always-encrypted/<version>"));
```

[The setup guide](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md) covers the whole path: the key, the permissions, the table and the first query. [Another one](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/encrypt-existing-data.md) encrypts columns that already hold data.

#### Finding what is missing

An encrypted query needs a login, permissions in the database and access to the key. This checks them all:

```csharp
Console.WriteLine(await stored.DiagnoseAsync()); // Or ISecureSqlConnectionFactory
```

```text
OK      Open the connection
OK      Always Encrypted is on
FAILED  See the definitions of the encryption keys: The user has no permission. Run in the database: GRANT VIEW ANY ...
```

The report holds no secrets, but it names servers, users and keys: write it to your logs, not to your users.

Lines that start with `WARNING` work but are not safe outside your computer, e.g. `TrustServerCertificate=True`. They do not change `Succeeded`.

#### Not trusting the server

SQL Server tells the application which columns are encrypted and where their master key is. If someone takes control of it, it could lie. These settings protect you:

```csharp
builder.Services.AddSecureSqlConnection(options =>
{
    options.ConnectionStringSecretName = "SqlConnectionString";
    options.TrustedKeyVaults.Add("my-keyvault");         // Never uses master keys of other vaults
    options.EncryptedColumns.Add("Patients.Diagnosis");  // DiagnoseAsync fails if it is not encrypted
});
```

- In the builder, they are `WithTrustedKeyVaults(...)` and `WithEncryptedColumns(...)`.
- `TrustedKeyVaults` takes names, or https addresses for other clouds. Without it, any vault is accepted. It does not apply to `AlwaysEncryptedProvider`, which serves connections of other code.
- `EncryptedColumns` finds mistakes, e.g. a migration that forgot to encrypt. It asks the server, so it does not stop one that lies.
- To refuse sending a value without encryption, set `ForceColumnEncryption = true` in its `SqlParameter`. With Entity Framework Core, use [`RequireEncryption()`](https://github.com/Diegoalru/AzureSecureAccess/blob/master/AzureSecureAccess.EntityFrameworkCore/README.md#never-sending-them-without-encryption), or [`IsEncrypted()`](https://github.com/Diegoalru/AzureSecureAccess/blob/master/AzureSecureAccess.EntityFrameworkCore/README.md#creating-them-with-migrations) so that migrations also create the column encrypted.

#### Rotating the master key

`AlwaysEncryptedKeys.CreateRotationScriptAsync` replaces the Key Vault key without encrypting the data again or stopping the application. [The setup guide](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md#rotating-the-master-key) shows the steps.

#### Entity Framework Core

With the [AzureSecureAccess.EntityFrameworkCore](https://www.nuget.org/packages/AzureSecureAccess.EntityFrameworkCore) package, a context is registered in one line and used as any other:

```csharp
builder.Services.AddSecureDbContext<AppDbContext>(options => options.ConnectionStringSecretName = "SqlConnectionString");
```

Set the exact length of encrypted columns, e.g. with `[MaxLength(100)]`: Always Encrypted rejects parameters of another size. Filter only by those with deterministic encryption.

#### Connections created by other code

An ORM or another library may create its own `SqlConnection`. If you can open it yourself, call `OpenConnectionAsync(connection)` of `ISecureSqlConnectionFactory`. Otherwise, register Key Vault for the whole process:

```csharp
AlwaysEncryptedProvider.RegisterKeyVaultProvider(new DefaultCredentialProvider().GetCredential());
```

Their connection string needs `Column Encryption Setting=Enabled`, and all of them share the last credential registered. SqlClient accepts global providers only once: if your application registers its own, this call throws `InvalidOperationException`.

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

Ready-to-use SQL connections:

```csharp
builder.Services.AddSecureSqlConnection(options => options.ConnectionStringSecretName = "SqlConnectionString");

public class OrderRepository(ISecureSqlConnectionFactory database)
{
    public async Task<int> CountAsync(CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Orders;";
        return (int)(await command.ExecuteScalarAsync(cancellationToken))!;
    }
}
```

With several databases, name each one and, if needed, give it its own identity for the encryption keys:

```csharp
builder.Services.AddSecureSqlConnection("people", options =>
{
    options.ConnectionStringSecretName = "PeopleConnectionString";
    options.AlwaysEncryptedCredential = new ManagedIdentityCredentialProvider(
        ManagedIdentityId.FromUserAssignedClientId("client-id"));
});

public class PeopleRepository([FromKeyedServices("people")] ISecureSqlConnectionFactory database) { /* ... */ }
```

- `AddSecureSqlConnection` turns on Always Encrypted. Set `EnableAlwaysEncrypted = false` to let the connection string decide.
- **Password rotation**: if SQL Server rejects a cached login, `OpenAsync` reads the secret again and, if it changed, tries once more. It reads it at most every 30 seconds. The builder's `OpenAsync` does the same. `CreateAsync` returns a closed connection, so it cannot do this.
- **Slow first request**: signing in to Azure can take seconds. With `WarmUpOnStart = true`, it is done while the application starts, together with opening a connection and reading the encryption keys. The application waits up to 30 seconds and starts anyway; if something failed, it is in the log.
- `ConnectionStringSecretName` is read from the vault set in `AddAzureSecureAccess`, or from its own with `options.KeyVaultName` or `options.VaultUri`. Both use the registered `ICredentialProvider`.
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
    - `KeyVaultAuthenticationException`: When no Azure token can be obtained (expired secret, no credential available).
    - `KeyVaultOperationException`: For other Azure-related failures.
- **`IsFatal`**: Every exception above has it. It is `false` when the failure is transient and trying again later may work.

### 7. Observability and Diagnostics

#### Health checks

```csharp
builder.Services.AddHealthChecks()
    .AddSecureSqlConnectionCheck()         // Or ("people") for a named connection
    .AddKeyVaultExpirationCheck(options => // Warns 30 days before, or options.WarningPeriod
    {
        options.SecretNames.Add("SqlConnectionString");
        options.CertificateNames.Add("MyCertificate");
    });

app.MapHealthChecks("/health"); // ASP.NET Core
```

- `AddSecureSqlConnectionCheck` opens the connection and runs a query. When it fails, the health report does not say why, because it may be public: the exception goes to the log. For Entity Framework Core, use `AddSecureDbContextCheck<AppDbContext>()`.
- With the server down, SqlClient keeps trying for `Connect Timeout`, 15 seconds by default. If whoever asks waits less, e.g. a load balancer, set `timeout: TimeSpan.FromSeconds(5)`.
- `AddKeyVaultExpirationCheck` answers `Degraded` when something expires soon, already expired or cannot be read, so a date alone does not take your application down. Change it for the last two with `failureStatus`. It reads each date once an hour at most, and needs the same permission as reading the secret or certificate.
- It only sees dates set in Key Vault. A secret has none unless you give it one.
- Its description names the secrets. ASP.NET Core does not return it by default; keep that in mind if you write your own response.

#### Metrics

They cover what SqlClient and the Azure SDK do not measure. With OpenTelemetry, call `metrics.AddMeter("AzureSecureAccess")`:

| Metric | Type | Tags |
|--------|------|------|
| `azure_secure_access.secret_cache.reads` | Counter | `result`: `hit`, `miss`, or `stale` when Key Vault did not answer |
| `azure_secure_access.key_vault.duration` | Histogram, seconds | `kind`: `secret` or `certificate`; `operation`; `error.type` if it failed |
| `azure_secure_access.sql.login_retries` | Counter | `result`: `success` or `failure` |

`key_vault.duration` includes retries and, the first time, signing in to Azure. `login_retries` counts the logins tried again because the password was rotated. No metric holds names of secrets, servers or users. The calls that unwrap the encryption keys are made by SqlClient and are not included.

#### Logging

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
| `SecureConnectionBuilder` | Fluent API to build SQL connections with encryption + Key Vault integration |
| `ISecureSqlConnectionFactory` | Creates or opens connections configured with `AddSecureSqlConnection` |
| `AlwaysEncryptedKeys`     | Creates the SQL that prepares a database for Always Encrypted and rotates its master key |
| `SqlConnectionDiagnosis`  | Result of `DiagnoseAsync`: what works and what is missing |
| `AlwaysEncryptedProvider` | Registers Key Vault for connections created by other code |

### Health checks

| Method                        | Purpose                                                      |
|-------------------------------|--------------------------------------------------------------|
| `AddSecureSqlConnectionCheck` | Checks that a connection opens and answers a query           |
| `AddKeyVaultExpirationCheck`  | Warns before a secret or certificate of a vault expires      |

---

## 🔄 Upgrading from 1.x

- **.NET 10 or later is required**, because SqlClient 8 requires it. Stay on 1.4.0 for .NET 8 or 9.
- **SqlClient goes from 6 to 8.** Among [its changes](https://github.com/dotnet/SqlClient/blob/main/release-notes/8.0/8.0.0.md), waiting for a pooled connection now counts toward `Connect Timeout`, and `MultiSubnetFailover` is on by default.
- **`SecureConnectionBuilder` no longer registers a credential for the whole process.** If other code relied on that, call `AlwaysEncryptedProvider.RegisterKeyVaultProvider`.
- **Column encryption providers your application registers globally are not used by connections from this library**, except the ones built into SqlClient.
- **Async methods have a single overload with an optional `CancellationToken`.** Calls compile unchanged. Your own `ISecretReader`, `ISecretManager` or `ICertificateProvider`, and mocks of them, need the new parameter.
- **`ResiliencePipelineProvider` is now internal**, and the logger of every provider is optional. `KeyVaultCertificateProvider` accepts a custom pipeline only together with your own clients.
- **Exception and log messages are in English.** Check any alert or test that looks for the Spanish text.

---

## 🏗️ Architecture

The library is organized by **domain**, not technical layers:

```
AzureSecureAccess
├── Authentication/       ← How to authenticate with Azure
├── Secrets/             ← How to manage secrets
├── Certificates/        ← How to retrieve certificates
├── DependencyInjection/ ← How to register everything in a host
├── HealthChecks/        ← How to know that everything works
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

### Unit Tests

```bash
dotnet test --filter-not-trait "Category=SqlServerIntegration"
```

### Integration Tests (Key Vault + Always Encrypted)

They need Docker, which runs SQL Server. Most use a local key instead of Key Vault. Those that also need Azure are skipped unless `RUN_INTEGRATION_TESTS=true` is set.

Required environment variables:

- `RUN_INTEGRATION_TESTS=true`
- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_KEYVAULT_KEY_ID`
- `AZURE_KEYVAULT_NAME`
- `AZURE_SQL_SERVER` and `AZURE_SQL_DATABASE` (optional, for the Azure SQL test; the app registration must be the server's Microsoft Entra administrator)

Instead of `AZURE_KEYVAULT_KEY_ID` you can set:

- `AZURE_KEY_NAME`
- `AZURE_KEY_VERSION`

Provision a Key Vault + RSA key + app registration:

- Bash: `./scripts/provision-keyvault.sh <resource-group> <location> <keyvault-name> <app-name>`
- PowerShell: `./scripts/provision-keyvault.ps1 -ResourceGroup <rg> -Location <loc> -KeyVaultName <kv> -AppName <app>`

Run integration tests:

```bash
RUN_INTEGRATION_TESTS=true dotnet test -f net10.0 --filter-trait "Category=SqlServerIntegration"
```

`./run-tests.sh` loads these variables from a `.env` file (see `.env.example`).

### Releasing

1. Set `Version` in `Package.props` and describe the changes in `CHANGELOG.md`, under a heading with that number.
2. In the same file, set `PackageValidationBaselineVersion` to the last published version. GitHub warns when it is behind.
3. Merge to `master`, wait for the checks, and push a tag with the same number:

```bash
git tag 2.2.0
git push origin 2.2.0
```

GitHub Actions publishes the package to NuGet.org and creates the release with those notes.

## Contributing

See [CONTRIBUTING.md](https://github.com/Diegoalru/AzureSecureAccess/blob/master/CONTRIBUTING.md).

## License

[MIT](https://github.com/Diegoalru/AzureSecureAccess/blob/master/LICENSE)
