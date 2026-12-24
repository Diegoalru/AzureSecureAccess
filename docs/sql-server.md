# SQL Server with Always Encrypted

## Opening a connection

Without dependency injection. With it, see [the other guide](dependency-injection.md).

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

## Preparing the database

The database needs its encryption keys before the first encrypted column. This returns the SQL that creates them from a Key Vault key:

```csharp
string sql = AlwaysEncryptedKeys.CreateScript(
    new DefaultCredentialProvider().GetCredential(),
    new Uri("https://my-keyvault.vault.azure.net/keys/always-encrypted/<version>"));
```

[The setup guide](always-encrypted-setup.md) covers the whole path: the key, the permissions, the table and the first query. [Another one](encrypt-existing-data.md) encrypts columns that already hold data.

## Finding what is missing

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

## Not trusting the server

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
- To refuse sending a value without encryption, set `ForceColumnEncryption = true` in its `SqlParameter`. With Entity Framework Core, use [`RequireEncryption()`](../AzureSecureAccess.EntityFrameworkCore/README.md#never-sending-them-without-encryption), or [`IsEncrypted()`](../AzureSecureAccess.EntityFrameworkCore/README.md#creating-them-with-migrations) so that migrations also create the column encrypted.

## Rotating the master key

`AlwaysEncryptedKeys.CreateRotationScriptAsync` replaces the Key Vault key without encrypting the data again or stopping the application. [The setup guide](always-encrypted-setup.md#rotating-the-master-key) shows the steps.

## Entity Framework Core

With the [AzureSecureAccess.EntityFrameworkCore](https://www.nuget.org/packages/AzureSecureAccess.EntityFrameworkCore) package, a context is registered in one line and used as any other:

```csharp
builder.Services.AddSecureDbContext<AppDbContext>(options => options.ConnectionStringSecretName = "SqlConnectionString");
```

Set the exact length of encrypted columns, e.g. with `[MaxLength(100)]`: Always Encrypted rejects parameters of another size. Filter only by those with deterministic encryption.

## Connections created by other code

An ORM or another library may create its own `SqlConnection`. If you can open it yourself, call `OpenConnectionAsync(connection)` of `ISecureSqlConnectionFactory`. Otherwise, register Key Vault for the whole process:

```csharp
AlwaysEncryptedProvider.RegisterKeyVaultProvider(new DefaultCredentialProvider().GetCredential());
```

Their connection string needs `Column Encryption Setting=Enabled`, and all of them share the last credential registered. SqlClient accepts global providers only once: if your application registers its own, this call throws `InvalidOperationException`.

## Classes

| Class                     | Purpose                                                                     |
|---------------------------|-----------------------------------------------------------------------------|
| `SecureConnectionBuilder` | Fluent API to build SQL connections with encryption + Key Vault integration |
| `ISecureSqlConnectionFactory` | Creates or opens connections configured with `AddSecureSqlConnection` |
| `AlwaysEncryptedKeys`     | Creates the SQL that prepares a database for Always Encrypted and rotates its master key |
| `SqlConnectionDiagnosis`  | Result of `DiagnoseAsync`: what works and what is missing |
| `AlwaysEncryptedProvider` | Registers Key Vault for connections created by other code |
