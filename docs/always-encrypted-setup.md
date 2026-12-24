# From an empty database to an encrypted column

Always Encrypted uses two keys:

- The **column master key** is an RSA key that never leaves Key Vault.
- The **column encryption key** encrypts the data. The database stores it wrapped by the master key, so neither the
  server nor its administrators can read the data.

This is done once per database. The application then only opens connections.

## 1. Create the key in Key Vault

```bash
az keyvault key create --vault-name my-keyvault --name always-encrypted --kty RSA --size 2048 \
  --query key.kid -o tsv
```

It prints the full address of the key, which the next steps use:
`https://my-keyvault.vault.azure.net/keys/always-encrypted/<version>`.

> **Do not delete this key or its versions.** Without them, the encrypted data is lost for good. Turn on purge protection
> in vaults that hold real data; it cannot be turned off later.

## 2. Grant permissions

| Identity                         | Vault with roles (RBAC)   | Vault with access policies, on keys  |
|----------------------------------|---------------------------|--------------------------------------|
| Whoever runs step 3              | `Key Vault Crypto User`   | `get`, `wrapKey`, `sign`, `verify`   |
| The application                  | `Key Vault Crypto User`   | `get`, `unwrapKey`, `verify`         |

If the connection string is also in Key Vault, the application needs to read secrets: the `Key Vault Secrets User` role,
or the `get` permission on secrets.

In SQL Server, step 3 needs `ALTER ANY COLUMN MASTER KEY` and `ALTER ANY COLUMN ENCRYPTION KEY`. The application needs
`VIEW ANY COLUMN MASTER KEY DEFINITION` and `VIEW ANY COLUMN ENCRYPTION KEY DEFINITION`. SQL Server gives them to every
user by default; **Azure SQL does not**. For example, for an application with a managed identity, whose name is that of
its Azure resource:

```sql
CREATE USER [my-app] FROM EXTERNAL PROVIDER;
ALTER ROLE db_datareader ADD MEMBER [my-app];
ALTER ROLE db_datawriter ADD MEMBER [my-app];
GRANT VIEW ANY COLUMN MASTER KEY DEFINITION TO [my-app];
GRANT VIEW ANY COLUMN ENCRYPTION KEY DEFINITION TO [my-app];
```

## 3. Create the keys in the database

Save this as `keys.cs`, with your key address, sign in with `az login`, and run `dotnet run keys.cs > keys.sql`:

```csharp
#:package AzureSecureAccess@2.2.0
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;

var keyId = new Uri("https://my-keyvault.vault.azure.net/keys/always-encrypted/<version>");
Console.WriteLine(AlwaysEncryptedKeys.CreateScript(new DefaultCredentialProvider().GetCredential(), keyId));
```

Run `keys.sql` in the database. It holds no secret, so it can be committed with your other scripts. Generate it only
once: every run creates a different key.

## 4. Create the table

```sql
CREATE TABLE Patients (
    Id INT IDENTITY PRIMARY KEY,
    NationalId NVARCHAR(20) COLLATE Latin1_General_BIN2 ENCRYPTED WITH (
        COLUMN_ENCRYPTION_KEY = ColumnEncryptionKey,
        ENCRYPTION_TYPE = DETERMINISTIC,
        ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL,
    Diagnosis NVARCHAR(100) ENCRYPTED WITH (
        COLUMN_ENCRYPTION_KEY = ColumnEncryptionKey,
        ENCRYPTION_TYPE = RANDOMIZED,
        ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
```

- `DETERMINISTIC` allows searching by an exact value, but shows which rows hold the same one. Text needs a `BIN2`
  collation.
- `RANDOMIZED` is safer, but the column cannot be used in filters or joins.

For columns that already hold data, follow [this other guide](encrypt-existing-data.md).

### With Entity Framework Core

Migrations can create the encrypted columns, with version 2.7.0 or later of `AzureSecureAccess.EntityFrameworkCore`:

```csharp
modelBuilder.Entity<Patient>().Property(p => p.NationalId).IsEncrypted(ColumnEncryption.Deterministic);
modelBuilder.Entity<Patient>().Property(p => p.Diagnosis).IsEncrypted();
```

Run `keys.sql` before the first migration, or paste its contents at the start of it with `migrationBuilder.Sql(...)`. Each
environment needs its own keys, so with several ones it is better to run it apart.

## 5. Use it

```csharp
await using var connection = await new SecureConnectionBuilder()
    .WithCredential(new DefaultCredentialProvider())
    .WithConnectionString("Server=...;Database=...;")
    .WithAlwaysEncrypted()
    .OpenAsync();

await using var command = connection.CreateCommand();
command.CommandText = "SELECT Diagnosis FROM Patients WHERE NationalId = @id;";
command.Parameters.Add("@id", SqlDbType.NVarChar, 20).Value = "1-2345-6789";
var diagnosis = (string?)await command.ExecuteScalarAsync();
```

Values for encrypted columns always travel as parameters, with the exact type and length of the column. A value written
inside the SQL text fails, because the server cannot encrypt it.

If something fails, replace `OpenAsync()` with `DiagnoseAsync()` and print the result: it says what is missing.

## Rotating the master key

Needs version 2.3.0 or later. Replaces the Key Vault key, e.g. because your policy asks for it. The data is not encrypted again, and the application
keeps working all the time.

1. Create a new version of the key, or another key, as in step 1. Give both identities the same permissions on it.
   Whoever runs the rotation also needs `unwrapKey` on the old one.
2. Create the script, review it and run it in the database. From then on, both keys work:

   ```csharp
   await using var connection = new SqlConnection("Server=...;Database=...;Authentication=Active Directory Default");
   await connection.OpenAsync();

   var newKeyId = new Uri("https://my-keyvault.vault.azure.net/keys/always-encrypted/<new version>");
   Console.WriteLine(await AlwaysEncryptedKeys.CreateRotationScriptAsync(connection, credential, newKeyId, "ColumnMasterKey2"));
   ```

3. Check that every application can use the new key.
4. Create the second script and run it. It removes the old key from the database, after checking that no data depends on it:

   ```csharp
   Console.WriteLine(await AlwaysEncryptedKeys.CreateRotationCleanupScriptAsync(connection, credential));
   ```

> **Keep the old key in Key Vault** while there are backups of the database from before the rotation. Without it, they
> cannot be read.

This does not change the column encryption key. If that one leaked, create another and encrypt the data again with the
[tools of SQL Server](encrypt-existing-data.md).
