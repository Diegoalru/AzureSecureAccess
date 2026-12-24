# Signing in, secrets and certificates

## Signing in to Azure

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

| Provider                            | Use Case                           | Example                            |
|-------------------------------------|------------------------------------|------------------------------------|
| `ClientSecretCredentialProvider`    | Service principal with secret      | Dev/test environments              |
| `CertificateCredentialProvider`     | Service principal with certificate | High-security production           |
| `ManagedIdentityCredentialProvider` | Azure-hosted resources             | App Service, AKS, VMs, Functions   |
| `DefaultCredentialProvider`         | Automatic fallback chain           | Local dev + production flexibility |

## Secrets

```csharp
using AzureSecureAccess.Secrets;

var secretProvider = new KeyVaultSecretProvider("my-keyvault", credential.GetCredential());

// Get the latest version of a secret
string apiKey = await secretProvider.GetSecretValueAsync("ApiKey");

// Get a specific version
string oldKey = await secretProvider.GetSecretVersionValueAsync("ApiKey", "abc123version");
```

### With Caching (reduces API calls)

```csharp
var baseProvider = new KeyVaultSecretProvider("my-keyvault", credential.GetCredential());
using var cachedProvider = new CachedSecretProvider(baseProvider, TimeSpan.FromMinutes(30));

// First call hits Key Vault, subsequent calls use cache for 30 minutes
string secret = await cachedProvider.GetSecretValueAsync("ApiKey");
```

### Choosing the duration

The default is 45 minutes. Key Vault charges about $0.03 per 10,000 reads, so a longer one saves almost nothing, while a leaked secret you replace stays in use until the cache expires:

| Duration   | Reads per month, per secret and instance | Longest use of a replaced secret |
|------------|------------------------------------------|----------------------------------|
| 45 minutes | About 960                                | 45 minutes                       |
| 1 day      | About 30                                 | 24 hours                         |

Set it with `CachedSecretProvider`, `WithCaching(duration)` or `options.SecretCacheDuration`.

If a service rejects a cached secret, e.g. a rotated API key, call `cachedProvider.Remove("ApiKey")` and read it again.

### When Key Vault does not answer

Once the cache expires, the application cannot connect until Key Vault is back. To keep using the last value for a limited time:

```csharp
options.SecretCacheOutageDuration = TimeSpan.FromHours(4); // In the builder: WithCaching(TimeSpan.FromMinutes(45), TimeSpan.FromHours(4))
```

- It is off by default, because a secret you replace during the outage may be used for that much longer. The value also stays in memory for that time.
- It only covers failures that may be gone later, such as no network or a 503. If Key Vault says that access was denied or that the secret does not exist, the value is forgotten. If Azure rejects the sign-in, it is not used.
- The application waits up to 10 seconds, writes a warning and uses the last value. Then it tries again every 30 seconds, when only one caller waits.
- It covers secrets, such as the connection string. Encryption keys have their own cache, in SqlClient's Key Vault provider, which this does not extend.
- It needs a value read before the outage: an application that starts during one has nothing to use.

You can pass your own `IMemoryCache` and share it between providers: entries are kept separate per vault. If it has a `SizeLimit`, each value counts as 1.

### Classes

| Class                    | Purpose                                                            |
|--------------------------|--------------------------------------------------------------------|
| `ISecretReader`          | Abstraction for secret retrieval (Read-only)                      |
| `ISecretManager`         | Abstraction for secret management (Read/Write/Delete)             |
| `KeyVaultSecretProvider` | Direct access to Azure Key Vault secrets                           |
| `CachedSecretProvider`   | Decorator that caches secrets in memory (implements `IDisposable`) |

## Certificates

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

### Classes

| Class                         | Purpose                                                  |
|-------------------------------|----------------------------------------------------------|
| `ICertificateProvider`        | Abstraction for certificate retrieval                    |
| `LocalCertificateProvider`    | Load from file system or OS certificate store            |
| `KeyVaultCertificateProvider` | Download certificates (with private keys) from Key Vault |
