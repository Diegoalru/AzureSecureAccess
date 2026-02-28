using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.Encryption;

public static class AzureEncryptionProvider
{
    private static int _isRegistered;

    public static void RegisterKeyVaultProvider(TokenCredential credential)
    {
        if (Interlocked.CompareExchange(ref _isRegistered, 1, 0) != 0) return;

        var azureKeyVaultProvider = new SqlColumnEncryptionAzureKeyVaultProvider(credential);
        SqlConnection.RegisterColumnEncryptionKeyStoreProviders(
            new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>
            {
                { SqlColumnEncryptionAzureKeyVaultProvider.ProviderName, azureKeyVaultProvider }
            }
        );
    }
}