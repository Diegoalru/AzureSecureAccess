# Dependency injection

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
