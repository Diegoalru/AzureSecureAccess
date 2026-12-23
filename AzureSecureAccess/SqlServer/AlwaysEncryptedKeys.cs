using System.Security.Cryptography;
using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Prepares a database for Always Encrypted.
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
        ArgumentNullException.ThrowIfNull(keyId);
        // Without the version, data would become unreadable once the Key Vault key is rotated.
        if (!keyId.IsAbsoluteUri || keyId.Scheme != Uri.UriSchemeHttps
            || keyId.AbsolutePath.Split('/') is not ["", "keys", { Length: > 0 }, { Length: > 0 }])
            throw new ArgumentException(
                "Use the full address of the key, with its version: https://<vault>.vault.azure.net/keys/<name>/<version>.", nameof(keyId));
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
            CREATE COLUMN MASTER KEY {Quote(masterKeyName)}
            WITH (
                KEY_STORE_PROVIDER_NAME = '{SqlColumnEncryptionAzureKeyVaultProvider.ProviderName}',
                KEY_PATH = '{keyId.AbsoluteUri.Replace("'", "''", StringComparison.Ordinal)}');

            CREATE COLUMN ENCRYPTION KEY {Quote(columnKeyName)}
            WITH VALUES (
                COLUMN_MASTER_KEY = {Quote(masterKeyName)},
                ALGORITHM = '{Algorithm}',
                ENCRYPTED_VALUE = 0x{Convert.ToHexString(wrappedKey)});
            """;
    }

    private static string Quote(string name) => $"[{name.Replace("]", "]]", StringComparison.Ordinal)}]";
}
