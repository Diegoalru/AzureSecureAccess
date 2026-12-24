# Encrypting columns that already hold data

SQL Server cannot do it alone, because it never has the key. The data travels to a trusted computer, is encrypted there and
returns. Microsoft's `SqlServer` module for PowerShell does it. This guide uses it with a key in Key Vault.

For an empty table none of this is needed: a migration with `IsEncrypted()` creates the column again.

## Before you start

- **Make a backup**, and check that you can restore it.
- **Practice with a copy** of the database. It shows how long it takes and whether something does not work with encryption.
- Create the keys, with steps 1 to 3 of [the setup guide](always-encrypted-setup.md).
- Choose the type of each column. `Deterministic` allows searching by an exact value, but shows which rows hold the same
  one. `Randomized` is safer, but does not allow filters, joins or indexes.
- Look for what stops working. Encrypted columns do not accept default values, check constraints, `LIKE`, ranges or
  sorting, nor being part of a computed column or a full-text index.
  [Microsoft's list](https://learn.microsoft.com/sql/relational-databases/security/encryption/always-encrypted-database-engine#limitations)
  is complete. Remove those constraints first, or the change fails.
- The encrypted text columns change to a `BIN2` collation, so searches distinguish upper and lower case.
- Plan a pause. While the data is encrypted, the table does not accept changes.
- Use a trusted computer, **never the one that runs SQL Server**: the key and the data pass through its memory.

## 1. Prepare the application

Publish first a version that connects with Always Encrypted, e.g. with this library, and sends every value of those columns
as a parameter with the exact type and length. It works with both plain and encrypted columns, so the change does not break
it. **Do not add `IsEncrypted()` or `RequireEncryption()` yet**: they refuse to send values to plain columns.

## 2. Encrypt the data

On the trusted computer, open **Windows PowerShell 5.1**, which comes with Windows, and install version **22.3.0** of the
module. In December 2026 the newest one, 22.4.5.1, lacks a file and fails with `System.IO.Pipelines`. In PowerShell 7.7,
both fail with `MissingMethodException`.

```powershell
Install-Module SqlServer -RequiredVersion 22.3.0 -Scope CurrentUser
Import-Module SqlServer -RequiredVersion 22.3.0

# Your user needs permission to use the key: see the setup guide. These tokens last about an hour.
az login
$sqlToken = az account get-access-token --resource https://database.windows.net --query accessToken -o tsv
$vaultToken = az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv

$database = Get-SqlDatabase -ServerInstance "my-server.database.windows.net" -Name "my-database" -AccessToken $sqlToken -Encrypt Mandatory
$columns = @(
    New-SqlColumnEncryptionSettings -ColumnName "dbo.Patients.NationalId" -EncryptionType Deterministic -EncryptionKey ColumnEncryptionKey
    New-SqlColumnEncryptionSettings -ColumnName "dbo.Patients.Diagnosis" -EncryptionType Randomized -EncryptionKey ColumnEncryptionKey
)
Set-SqlColumnEncryption -InputObject $database -ColumnEncryptionSettings $columns -LogFileDirectory . `
    -AccessToken $sqlToken -KeyVaultAccessToken $vaultToken
```

Outside Azure SQL, use `Get-SqlDatabase -ConnectionString "..."` and leave out both `-AccessToken`.

Even a small table takes minutes in the smallest sizes of Azure SQL. If it fails, the original table does not change. If you
interrupt it, a table whose name starts with `tmp_ms_xx_` may remain, with an encrypted copy: delete it. If it stops without saying why, run it again with `-AllowVerboseLogging` and look at the log.

With large tables, `-UseOnlineApproach -MaxDowntimeInSeconds 180` allows changes almost until the end. It takes longer,
needs a primary key and uses change tracking in the database while it works.

## 3. Check it

```sql
SELECT t.name AS [table], c.name AS [column], c.encryption_type_desc, k.name AS [key], c.collation_name
FROM sys.columns c
JOIN sys.tables t ON t.object_id = c.object_id
JOIN sys.column_encryption_keys k ON k.column_encryption_key_id = c.column_encryption_key_id;
```

Then forget the old query plans. **Without this, queries that worked before fail** with `Operand type clash`. If there are stored
procedures, functions, views or triggers that use those columns, run the second line for each one:

```sql
ALTER DATABASE SCOPED CONFIGURATION CLEAR PROCEDURE_CACHE;
EXEC sp_refresh_parameter_encryption 'dbo.MyProcedure';
```

**Restart the application**: it remembers for hours which parameters were not encrypted. Then check that it reads, saves and
searches as before.

## 4. Protect what comes next

Add `IsEncrypted()` to those properties, with the same types and key name, create a migration and apply it:

```csharp
modelBuilder.Entity<Patient>().Property(p => p.NationalId).IsEncrypted(ColumnEncryption.Deterministic);
modelBuilder.Entity<Patient>().Property(p => p.Diagnosis).IsEncrypted();
```

The migration finds the columns already encrypted, so it does not touch them. If one is not, or uses another type or key,
the migration fails without changing anything. In new or empty databases it creates them encrypted. From then on, the
application never sends those values without encryption.

Without Entity Framework Core, use `EncryptedColumns` and `DiagnoseAsync()`.

## Going back

Before reverting that migration, decrypt the data: repeat step 2 with `-EncryptionType Plaintext` and without
`-EncryptionKey`, and then step 3. The text columns keep the `BIN2` collation.

## The old data is still somewhere

Encrypting the table does not remove the copies made before. The data is still readable in:

- Backups from before the change. Azure SQL also keeps its own, to restore to an earlier moment, until their retention ends.
- The transaction log and the free space of the database files, until they are reused.
- Copies in other environments, exported files and logs of the application.

Delete them when your policy allows it, or protect them as confidential data.
