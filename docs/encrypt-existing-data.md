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
  is complete. Remove those constraints first.
- Plan a pause. While the data is encrypted, the table does not accept changes.
- Use a trusted computer, **never the one that runs SQL Server**: the key and the data pass through its memory.

## 1. Prepare the application

Publish first a version that connects with Always Encrypted, e.g. with this library, and sends every value of those columns
as a parameter with the exact type and length. It works with both plain and encrypted columns, so the change does not break
it. **Do not add `IsEncrypted()` or `RequireEncryption()` yet**: they refuse to send values to plain columns.

## 2. Encrypt the data

In PowerShell 7, on the trusted computer:

```powershell
Install-Module SqlServer -MinimumVersion 22.0.50 -Scope CurrentUser
Import-Module SqlServer

# Your user needs permission to use the key: see the setup guide.
Add-SqlAzureAuthenticationContext -Interactive

$database = Get-SqlDatabase -ConnectionString "Server=...;Database=...;Authentication=Active Directory Interactive;Encrypt=True"
$columns = @(
    New-SqlColumnEncryptionSettings -ColumnName "dbo.Patients.NationalId" -EncryptionType Deterministic -EncryptionKey ColumnEncryptionKey
    New-SqlColumnEncryptionSettings -ColumnName "dbo.Patients.Diagnosis" -EncryptionType Randomized -EncryptionKey ColumnEncryptionKey
)
Set-SqlColumnEncryption -InputObject $database -ColumnEncryptionSettings $columns -LogFileDirectory .
```

With large tables, `-UseOnlineApproach -MaxDowntimeInSeconds 180` allows changes almost until the end. It takes longer,
needs a primary key and turns on change tracking in the database.

## 3. Check it

```sql
SELECT t.name AS [table], c.name AS [column], c.encryption_type_desc, k.name AS [key], c.collation_name
FROM sys.columns c
JOIN sys.tables t ON t.object_id = c.object_id
JOIN sys.column_encryption_keys k ON k.column_encryption_key_id = c.column_encryption_key_id;
```

Then forget the old query plans. If there are stored procedures, functions, views or triggers that use those columns, run
the second line for each one:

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

## The old data is still somewhere

Encrypting the table does not remove the copies made before. The data is still readable in:

- Backups from before the change. Azure SQL also keeps its own, to restore to an earlier moment, until their retention ends.
- The transaction log and the free space of the database files, until they are reused.
- Copies in other environments, exported files and logs of the application.

Delete them when your policy allows it, or protect them as confidential data.
