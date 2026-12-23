using System.Security.Cryptography;
using System.Text;
using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Creates the keys of a database for Always Encrypted and rotates its master key.
/// </summary>
public static class AlwaysEncryptedKeys
{
    private const string Algorithm = "RSA_OAEP";

    /// <summary>
    ///     Creates a new column encryption key, wraps it with a Key Vault key and returns the SQL that registers both in a
    ///     database.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         The script holds no secret: the column key is wrapped, and only Key Vault can unwrap it. Run it once per
    ///         database, e.g. from a migration. Every call creates a different column key.
    ///     </para>
    ///     <para>
    ///         The identity needs the <c>get</c>, <c>wrapKey</c>, <c>sign</c> and <c>verify</c> permissions on the key.
    ///     </para>
    /// </remarks>
    /// <param name="credential">Identity that uses the Key Vault key.</param>
    /// <param name="keyId">
    ///     Full address of an RSA key, with its version, e.g. <c>https://my-keyvault.vault.azure.net/keys/my-key/abc123</c>.
    /// </param>
    /// <param name="masterKeyName">Name of the column master key in the database.</param>
    /// <param name="columnKeyName">Name of the column encryption key in the database, used by <c>ENCRYPTED WITH</c>.</param>
    public static string CreateScript(TokenCredential credential, Uri keyId,
        string masterKeyName = "ColumnMasterKey", string columnKeyName = "ColumnEncryptionKey")
    {
        ArgumentNullException.ThrowIfNull(credential);
        return CreateScript(new SqlColumnEncryptionAzureKeyVaultProvider(credential), keyId, masterKeyName, columnKeyName);
    }

    internal static string CreateScript(SqlColumnEncryptionKeyStoreProvider keyStore, Uri keyId,
        string masterKeyName, string columnKeyName)
    {
        ValidateKeyId(keyId, nameof(keyId));
        ArgumentException.ThrowIfNullOrWhiteSpace(masterKeyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(columnKeyName);

        byte[] wrappedKey;
        var columnKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            wrappedKey = keyStore.EncryptColumnEncryptionKey(keyId.AbsoluteUri, Algorithm, columnKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(columnKey);
        }

        return $"""
            {CreateMasterKey(masterKeyName, keyId)}

            CREATE COLUMN ENCRYPTION KEY {Quote(columnKeyName)}
            WITH VALUES (
                COLUMN_MASTER_KEY = {Quote(masterKeyName)},
                ALGORITHM = '{Algorithm}',
                ENCRYPTED_VALUE = 0x{Convert.ToHexString(wrappedKey)});
            """;
    }

    /// <summary>
    ///     First half of rotating the master key: returns the SQL that registers a new one and wraps every column key with
    ///     it too. The data is not touched.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         After running it, both master keys work, so applications can get access to the new one without downtime. Then
    ///         finish with <see cref="CreateRotationCleanupScriptAsync(SqlConnection, TokenCredential, string, CancellationToken)" />.
    ///     </para>
    ///     <para>
    ///         The identity needs <c>get</c>, <c>unwrapKey</c> and <c>verify</c> on the old key, and also <c>wrapKey</c> and
    ///         <c>sign</c> on the new one. Nothing is changed in the database or in Key Vault: the script does it.
    ///     </para>
    /// </remarks>
    /// <param name="connection">Open connection to the database.</param>
    /// <param name="credential">Identity that uses both Key Vault keys.</param>
    /// <param name="newKeyId">Full address of the new key, with its version. It can be a new version of the same key.</param>
    /// <param name="newMasterKeyName">Name for the new column master key in the database, not used yet.</param>
    /// <param name="oldMasterKeyName">Name of the column master key to replace.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <exception cref="InvalidOperationException">The keys in the database do not allow the rotation. The message says why.</exception>
    public static Task<string> CreateRotationScriptAsync(SqlConnection connection, TokenCredential credential, Uri newKeyId,
        string newMasterKeyName, string oldMasterKeyName = "ColumnMasterKey", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return CreateRotationScriptAsync(connection, new SqlColumnEncryptionAzureKeyVaultProvider(credential), newKeyId,
            newMasterKeyName, oldMasterKeyName, cancellationToken);
    }

    internal static async Task<string> CreateRotationScriptAsync(SqlConnection connection,
        SqlColumnEncryptionKeyStoreProvider keyStore, Uri newKeyId, string newMasterKeyName, string oldMasterKeyName,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ValidateKeyId(newKeyId, nameof(newKeyId));
        ArgumentException.ThrowIfNullOrWhiteSpace(newMasterKeyName);

        var script = new StringBuilder(CreateMasterKey(newMasterKeyName, newKeyId));
        foreach (var (old, other) in await ReadKeysOfAsync(connection, oldMasterKeyName, cancellationToken).ConfigureAwait(false))
        {
            if (other is not null)
                throw new InvalidOperationException(
                    $"Column key '{old.Name}' already has a second master key, '{other.MasterKeyName}'. Finish that rotation first.");
            if (string.Equals(old.MasterKeyPath, newKeyId.AbsoluteUri, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"'{oldMasterKeyName}' already uses {newKeyId}.");

            var columnKey = await old.UnwrapAsync(keyStore, cancellationToken).ConfigureAwait(false);
            try
            {
                var wrappedKey = await Task.Run(
                    () => keyStore.EncryptColumnEncryptionKey(newKeyId.AbsoluteUri, Algorithm, columnKey), cancellationToken).ConfigureAwait(false);
                script.Append($"""


                    ALTER COLUMN ENCRYPTION KEY {Quote(old.Name)}
                    ADD VALUE (
                        COLUMN_MASTER_KEY = {Quote(newMasterKeyName)},
                        ALGORITHM = '{Algorithm}',
                        ENCRYPTED_VALUE = 0x{Convert.ToHexString(wrappedKey)});
                    """);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(columnKey);
            }
        }

        return InTransaction(script.ToString());
    }

    /// <summary>
    ///     Second half of rotating the master key: returns the SQL that removes the old one from the database.
    /// </summary>
    /// <remarks>
    ///     First it checks that every column key can also be unwrapped with its other master key, and that the result is the
    ///     same. Applications without access to the new master key stop working after running the script. Keep the old key
    ///     in Key Vault while there are backups of the database from before the rotation.
    /// </remarks>
    /// <param name="connection">Open connection to the database.</param>
    /// <param name="credential">Identity with <c>get</c>, <c>unwrapKey</c> and <c>verify</c> on both Key Vault keys.</param>
    /// <param name="oldMasterKeyName">Name of the column master key to remove.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <exception cref="InvalidOperationException">Removing the old master key would lose data.</exception>
    public static Task<string> CreateRotationCleanupScriptAsync(SqlConnection connection, TokenCredential credential,
        string oldMasterKeyName = "ColumnMasterKey", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return CreateRotationCleanupScriptAsync(
            connection, new SqlColumnEncryptionAzureKeyVaultProvider(credential), oldMasterKeyName, cancellationToken);
    }

    internal static async Task<string> CreateRotationCleanupScriptAsync(SqlConnection connection,
        SqlColumnEncryptionKeyStoreProvider keyStore, string oldMasterKeyName, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);

        var script = new StringBuilder();
        foreach (var (old, other) in await ReadKeysOfAsync(connection, oldMasterKeyName, cancellationToken).ConfigureAwait(false))
        {
            if (other is null)
                throw new InvalidOperationException(
                    $"Column key '{old.Name}' only has the master key '{oldMasterKeyName}': without it, its data would be lost. " +
                    "Run the script of CreateRotationScriptAsync first.");

            var oldKey = await old.UnwrapAsync(keyStore, cancellationToken).ConfigureAwait(false);
            var newKey = await other.UnwrapAsync(keyStore, cancellationToken).ConfigureAwait(false);
            var isSame = CryptographicOperations.FixedTimeEquals(oldKey, newKey);
            CryptographicOperations.ZeroMemory(oldKey);
            CryptographicOperations.ZeroMemory(newKey);
            if (!isSame)
                throw new InvalidOperationException(
                    $"The master keys '{oldMasterKeyName}' and '{other.MasterKeyName}' hold different values for column key " +
                    $"'{old.Name}'. Removing the old one would lose data.");

            script.AppendLine($"ALTER COLUMN ENCRYPTION KEY {Quote(old.Name)} DROP VALUE (COLUMN_MASTER_KEY = {Quote(old.MasterKeyName)});");
        }

        script.Append($"DROP COLUMN MASTER KEY {Quote(oldMasterKeyName)};");
        return InTransaction(script.ToString());
    }

    /// <summary>
    ///     Returns the column keys wrapped by a master key, each with its value for another master key, if any.
    /// </summary>
    private static async Task<List<(ColumnKeyValue Value, ColumnKeyValue? Other)>> ReadKeysOfAsync(
        SqlConnection connection, string masterKeyName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(masterKeyName);
        if (await ColumnKeys.FindMissingPermissionsAsync(connection, cancellationToken).ConfigureAwait(false) is { } missing)
            throw new InvalidOperationException(missing);

        var all = await ColumnKeys.ReadAsync(connection, cancellationToken).ConfigureAwait(false);
        var keys = all.Where(value => value.MasterKeyName == masterKeyName)
            .Select(value => (value, all.Find(other => other.Name == value.Name && other.MasterKeyName != masterKeyName)))
            .ToList();
        if (keys.Count == 0)
            throw new InvalidOperationException($"No column encryption key uses the master key '{masterKeyName}'.");
        if (all.Find(value => !value.IsInKeyVault && keys.Exists(key => key.value.Name == value.Name)) is { } foreign)
            throw new InvalidOperationException($"The master key '{foreign.MasterKeyName}' is in '{foreign.KeyStoreName}', not in Key Vault.");
        return keys;
    }

    private static void ValidateKeyId(Uri keyId, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(keyId, parameterName);
        // Without the version, data would become unreadable once the Key Vault key is rotated.
        if (!keyId.IsAbsoluteUri || keyId.Scheme != Uri.UriSchemeHttps
            || keyId.AbsolutePath.Split('/') is not ["", "keys", { Length: > 0 }, { Length: > 0 }])
            throw new ArgumentException(
                "Use the full address of the key, with its version: https://<vault>.vault.azure.net/keys/<name>/<version>.", parameterName);
    }

    private static string CreateMasterKey(string name, Uri keyId) => $"""
        CREATE COLUMN MASTER KEY {Quote(name)}
        WITH (
            KEY_STORE_PROVIDER_NAME = '{SqlColumnEncryptionAzureKeyVaultProvider.ProviderName}',
            KEY_PATH = '{keyId.AbsoluteUri.Replace("'", "''", StringComparison.Ordinal)}');
        """;

    // All or nothing, so a failure does not leave some keys rotated and others not.
    private static string InTransaction(string sql) => $"""
        SET XACT_ABORT ON;
        BEGIN TRANSACTION;

        {sql}

        COMMIT;
        """;

    private static string Quote(string name) => $"[{name.Replace("]", "]]", StringComparison.Ordinal)}]";
}
