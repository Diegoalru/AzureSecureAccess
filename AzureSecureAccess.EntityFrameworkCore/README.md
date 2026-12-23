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
- Create the keys and the encrypted columns with SQL, e.g. in a migration.
  [The setup guide](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md) shows how.
- To use the connection directly, e.g. with Dapper, call `context.Database.OpenConnectionAsync()` first.

[The sample API](https://github.com/Diegoalru/AzureSecureAccess/tree/master/samples/PatientsApi) is a complete example.
