# Changelog

The section of each version becomes its release notes on GitHub.

## 2.7.2

Compatible with 2.7.1: no code changes are needed to upgrade.

### Fixed
- `CachedSecretProvider` could not read any secret with your own `IMemoryCache` when it had a `SizeLimit`. Now each value counts as 1.

## 2.7.1

No code changes.

### Added
- The packages include a list of their components (SBOM, in SPDX format), created with Microsoft's official tool. Security scanners use it to find components with vulnerabilities.

### Changed
- The README is shorter. The details moved to [guides](https://github.com/Diegoalru/AzureSecureAccess#-guides), one per topic.

## 2.7.0

Compatible with 2.6.0: no code changes are needed to upgrade.

### Added
- `IsEncrypted`, in the Entity Framework Core package: migrations create the column with Always Encrypted, without writing SQL. It includes `RequireEncryption`. With data in the table, the migration fails without changing anything.
- A guide to [encrypt columns that already hold data](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/encrypt-existing-data.md).

## 2.6.0

Compatible with 2.5.0: no code changes are needed to upgrade. Everything new is off by default.

### Added
- `SecretCacheOutageDuration`, or `WithCaching(cacheDuration, outageDuration)` in the builder: keeps using an expired secret for a limited time while Key Vault does not answer. Never when Key Vault says that access was denied or that the secret does not exist.
- `WarmUpOnStart`, in `AddSecureSqlConnection` and `AddSecureDbContext`: signs in, opens a connection and reads the encryption keys while the application starts, so the first request does not wait.
- The `azure_secure_access.secret_cache.reads` metric has a new result, `stale`, for values used during an outage.

## 2.5.0

Compatible with 2.4.0: no code changes are needed to upgrade.

### Added
- `TrustedKeyVaults`, or `WithTrustedKeyVaults` in the builder: only uses master keys of your vaults, even if a compromised SQL Server names another one.
- `RequireEncryption`, in the Entity Framework Core package: the values of a property never reach SQL Server without encryption, whatever the server says about the column.
- `EncryptedColumns`, or `WithEncryptedColumns`: `DiagnoseAsync` fails if the database stores one of those columns without encryption.
- `DiagnoseAsync` warns about connection settings that are not safe, such as `TrustServerCertificate=True`. Warnings do not change `Succeeded`.

## 2.4.0

Compatible with 2.3.0: no code changes are needed to upgrade.

### Added
- `AddSecureSqlConnectionCheck`, and `AddSecureDbContextCheck` in the Entity Framework Core package, add a health check that opens the connection and runs a query.
- `AddKeyVaultExpirationCheck` adds a health check that warns before secrets and certificates expire.
- Metrics, in the `AzureSecureAccess` meter: reads from the secret cache, duration of Key Vault operations, and logins tried again after rotating a password.

### Changed
- New dependency: `Microsoft.Extensions.Diagnostics.HealthChecks`, from Microsoft and already part of ASP.NET Core.

## 2.3.0

Compatible with 2.2.0: no code changes are needed to upgrade.

### Added
- New package, [AzureSecureAccess.EntityFrameworkCore](https://www.nuget.org/packages/AzureSecureAccess.EntityFrameworkCore): `AddSecureDbContext` registers an Entity Framework Core context in one line. `UseSqlServer` also accepts an `ISecureSqlConnectionFactory`, for factories and pools.
- `DiagnoseAsync`, in `SecureConnectionBuilder` and `ISecureSqlConnectionFactory`, checks the connection, the permissions and the access to the keys, and says what is missing.
- `AlwaysEncryptedKeys.CreateRotationScriptAsync` and `CreateRotationCleanupScriptAsync` replace the column master key without encrypting the data again.
- `ISecureSqlConnectionFactory.OpenConnectionAsync` opens a connection created by other code.
- [A sample API](https://github.com/Diegoalru/AzureSecureAccess/tree/master/samples/PatientsApi) with ASP.NET Core and managed identity.

### Fixed
- The setup guide now grants the permissions to see the encryption keys, which Azure SQL does not give by default.

## 2.2.0

Compatible with 2.1.0: no code changes are needed to upgrade.

### Added
- `AlwaysEncryptedKeys.CreateScript` creates a column encryption key, wraps it with a Key Vault key and returns the SQL that registers both.
- [A guide](https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/always-encrypted-setup.md) from an empty database to an encrypted column, with the permissions each identity needs.
- `AddSecureSqlConnection` can read the connection string of each database from a different vault, with `KeyVaultName` or `VaultUri`.
- Every public member has IntelliSense documentation.

### Fixed
- `AddSecureSqlConnection` ignored the Key Vault secret when `ConnectionString` was an empty text, e.g. left blank in `appsettings.json`.

## 2.1.0

Compatible with 2.0.0: no code changes are needed to upgrade.

### Added
- `SecureConnectionBuilder.OpenAsync()` builds and opens the connection. With `WithCaching()`, it also reconnects after the SQL password is rotated in Key Vault.
- `WithConnectionStringFromKeyVault(Uri, string)` accepts the full Key Vault address, for other Azure clouds such as China or US Government.
- `CachedSecretProvider.Remove(name)` forgets a cached secret, e.g. when a service rejects it.
- `LocalCertificateProvider.FromStore(thumbprint, StoreLocation)` can read the local machine's store.
- The README explains how to use Entity Framework Core with encrypted columns.

### Fixed
- Blocking on async methods (`.Result`, `.Wait()`) no longer deadlocks in desktop apps.
- If the Key Vault secret is not a valid connection string, the error names the secret and no longer risks showing part of its content.

## 2.0.0

The library now focuses on SQL Server connections with Always Encrypted. Each connection uses its own identity, so one application can read several databases with different permissions.

### Added
- `AddSecureSqlConnection` registers `ISecureSqlConnectionFactory`, which returns ready-to-use connections. Databases can be named.
- `WithAlwaysEncrypted()` turns on encryption without touching the connection string.
- When the SQL password is rotated in Key Vault, the factory's `OpenAsync` reads it again and reconnects.

### Breaking changes
- Requires .NET 10 or later. Stay on 1.4.0 for .NET 8 or 9.
- Microsoft.Data.SqlClient goes from 6 to 8.
- `SecureConnectionBuilder` no longer registers its credential for the whole process.
- Implementations and mocks of `ISecretReader`, `ISecretManager` and `ICertificateProvider` need the `CancellationToken` parameter.
- `ResiliencePipelineProvider` is internal, and some provider constructors were merged.
- Exception and log messages are in English.

See [Upgrading from 1.x](https://github.com/Diegoalru/AzureSecureAccess#-upgrading-from-1x) for what to change.

## 1.4.0

Fixes and hardening. This is the last version for .NET 8 and 9.

### Added
- `LocalCertificateProvider.FromFile` opens password-protected files.
- `KeyVaultAuthenticationException`, thrown when no Azure token can be obtained.
- IntelliSense documentation and embedded debug symbols.

### Fixed
- Local certificates load by their content (PKCS#12, PEM or DER), and PEM files keep their private key.
- Secrets of different vaults no longer mix in a shared `IMemoryCache`.
- A slow secret no longer blocks reading the others from the cache.
- `IsFatal` is `false` for transient Key Vault errors.
- A failed Always Encrypted registration always reports a clear error.
- `SecureConnectionBuilder` logs a warning when a direct connection string makes it ignore the Key Vault secret.
