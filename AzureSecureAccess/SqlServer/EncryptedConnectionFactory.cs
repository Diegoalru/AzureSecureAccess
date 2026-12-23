using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Creates connections that decrypt with their own Key Vault credential instead of a process-wide one.
/// </summary>
/// <remarks>
///     Keep the instance: the provider caches the decrypted column encryption keys.
/// </remarks>
internal sealed class EncryptedConnectionFactory(SqlColumnEncryptionKeyStoreProvider keyStoreProvider)
{
    private readonly Dictionary<string, SqlColumnEncryptionKeyStoreProvider> _providers =
        new(StringComparer.OrdinalIgnoreCase) { [SqlColumnEncryptionAzureKeyVaultProvider.ProviderName] = keyStoreProvider };

    internal SqlConnection Create(string connectionString, bool enableAlwaysEncrypted)
    {
        if (enableAlwaysEncrypted)
            connectionString = new SqlConnectionStringBuilder(connectionString)
            {
                ColumnEncryptionSetting = SqlConnectionColumnEncryptionSetting.Enabled
            }.ConnectionString;

        var connection = new SqlConnection(connectionString);
        connection.RegisterColumnEncryptionKeyStoreProvidersOnConnection(_providers);
        return connection;
    }
}
