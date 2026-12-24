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

In an application with dependency injection, [`AddSecureSqlConnection`](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/dependency-injection.md) does the same.

Upgrading from 1.x? See [what changed](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/upgrading-from-1.x.md).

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

## 🚀 Quick start

In an application with dependency injection, e.g. ASP.NET Core:

```csharp
builder.Services.AddAzureSecureAccess(options => options.KeyVaultName = "my-keyvault");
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

Without anything else it signs in with `DefaultAzureCredential`, which uses `az login` on your computer and the managed identity in Azure. To choose the identity or read other secrets and certificates, see [the guide](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/dependency-injection.md).

With Entity Framework Core, add [AzureSecureAccess.EntityFrameworkCore](https://www.nuget.org/packages/AzureSecureAccess.EntityFrameworkCore) and use the context as any other:

```csharp
builder.Services.AddSecureDbContext<AppDbContext>(options => options.ConnectionStringSecretName = "SqlConnectionString");
```

If something fails, `DiagnoseAsync()` says [what is missing](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/sql-server.md#finding-what-is-missing).

---

## 📚 Guides

| Guide | What it covers |
|-------|----------------|
| [Preparing the database](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md) | From nothing to the first encrypted column: key, permissions, table and query. Rotating the master key |
| [Encrypting existing data](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/encrypt-existing-data.md) | Columns that already hold data |
| [SQL Server](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/sql-server.md) | Opening connections, finding what is missing, not trusting the server |
| [Entity Framework Core](https://github.com/Diegoalru/AzureSecureAccess/blob/master/AzureSecureAccess.EntityFrameworkCore/README.md) | Contexts, migrations and values that never travel without encryption |
| [Dependency injection](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/dependency-injection.md) | Several databases, password rotation, warming up |
| [Sign-in, secrets and certificates](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/secrets-and-certificates.md) | Identities, caching, Key Vault outages, certificates |
| [Errors, health checks, metrics and logs](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/errors-and-monitoring.md) | Knowing that it works, and why it does not |
| [Upgrading from 1.x](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/upgrading-from-1.x.md) | What changed in 2.0 |

---

## 🔒 Security Best Practices

1. **Use Managed Identity in production** — Eliminates credential management
2. **Enable caching** — Reduces API calls but be mindful of secret rotation
3. **Use Always Encrypted** — Protects data at rest and in transit from DBAs
4. **Store connection strings in Key Vault** — Never hardcode credentials
5. **Apply the least privilege** — Grant only necessary Key Vault permissions

---

## Contributing

See [CONTRIBUTING.md](https://github.com/Diegoalru/AzureSecureAccess/blob/master/CONTRIBUTING.md): how to run the tests, the style and how to release.

## License

[MIT](https://github.com/Diegoalru/AzureSecureAccess/blob/master/LICENSE)
