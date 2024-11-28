using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.Encryption;

public static class AzureEncryptionProvider
{
    private static bool _isRegistered = false;

    public static void RegisterKeyVaultProvider(TokenCredential credential)
    {
        if (_isRegistered) return;

        var azureKeyVaultProvider = new SqlColumnEncryptionAzureKeyVaultProvider(credential);
        SqlConnection.RegisterColumnEncryptionKeyStoreProviders(
            new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>
            {
                { SqlColumnEncryptionAzureKeyVaultProvider.ProviderName, azureKeyVaultProvider }
            }
        );

        _isRegistered = true;
    }
}