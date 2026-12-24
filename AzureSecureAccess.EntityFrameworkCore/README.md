# Azure Secure Access for Entity Framework Core

Contexts that connect to SQL Server with **Always Encrypted**, keeping the connection string and the column master key in
**Azure Key Vault**. It extends [AzureSecureAccess](https://www.nuget.org/packages/AzureSecureAccess).

```bash
dotnet add package AzureSecureAccess.EntityFrameworkCore
```

```csharp
builder.Services.AddAzureSecureAccess(options => options.KeyVaultName = "my-keyvault");
builder.Services.AddSecureDbContext<ShopContext>(options => options.ConnectionStringSecretName = "SqlConnectionString");
```

The context is then used as any other. Each time it opens the connection, it takes the connection string from the cache,
and reads it again if the password was rotated.

To sign in and connect while the application starts, instead of in the first request, set `options.WarmUpOnStart = true`.

If something fails, ask what is missing:

```csharp
var connections = app.Services.GetRequiredKeyedService<ISecureSqlConnectionFactory>(typeof(ShopContext).FullName);
Console.WriteLine(await connections.DiagnoseAsync());
```

To watch it from outside, e.g. a load balancer, add a health check:

```csharp
builder.Services.AddHealthChecks().AddSecureDbContextCheck<ShopContext>();
app.MapHealthChecks("/health");
```

With a factory, a pool or a connection you already registered:

```csharp
builder.Services.AddSecureSqlConnection(options => options.ConnectionStringSecretName = "SqlConnectionString");
builder.Services.AddDbContextFactory<ShopContext>((services, options) =>
    options.UseSqlServer(services.GetRequiredService<ISecureSqlConnectionFactory>()));
```

## Encrypted columns

- Set their exact length, e.g. with `[MaxLength(100)]`: Always Encrypted rejects parameters of another size.
- Filter only by columns with deterministic encryption, and only for equality.
- To use the connection directly, e.g. with Dapper, call `context.Database.OpenConnectionAsync()` first.

### Creating them with migrations

[Create the keys](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md) once per
database, and say which properties are encrypted:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    var patient = modelBuilder.Entity<Patient>();
    patient.Property(p => p.Diagnosis).IsEncrypted();
    // Only if you search by it: it shows which rows hold the same value.
    patient.Property(p => p.NationalId).IsEncrypted(ColumnEncryption.Deterministic);
}
```

- `dotnet ef migrations add` then creates those columns with Always Encrypted. It includes `RequireEncryption()`, explained
  below.
- If the column already exists, the migration creates it again when the table is empty. With data it fails without changing
  anything, until you
  [encrypt the data](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/encrypt-existing-data.md).
- A new required column needs an empty table, because encrypted columns do not accept default values. Otherwise make it
  optional. For the same reason, `HasData()` does not work with them.
- The context must be registered with `AddSecureDbContext`, also for `dotnet ef`. With the usual
  `UseSqlServer(connectionString)`, the migration creates **columns without encryption**.

### Never sending them without encryption

SQL Server says which columns are encrypted. If a migration forgot one, or someone took control of the server, the value
would travel without encryption. `IsEncrypted()` makes that fail before the value leaves the application. If you create the
columns with SQL, mark the property instead:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
    => modelBuilder.Entity<Patient>().Property(p => p.Diagnosis).RequireEncryption();
```

- `RequireEncryption()` does not encrypt the column.
- Filter with variables: a constant, as in `p.NationalId == "1-2345"`, would travel inside the SQL text, so it is rejected.
- It covers LINQ queries and `SaveChanges`. It does not cover SQL you write yourself, e.g. with `FromSql`, or contexts
  connected with the usual `UseSqlServer(connectionString)`.

To limit which vaults can hold the master key, use `options.TrustedKeyVaults` in `AddSecureDbContext`.

[The sample API](https://github.com/Diegoalru/AzureSecureAccess/tree/master/samples/PatientsApi) is a complete example.
