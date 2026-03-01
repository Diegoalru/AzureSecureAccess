using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

public static class AlwaysEncryptedProvider
{
    private static int _isRegistered;
    private static readonly ProxyCredential _proxy = new();

    public static void RegisterKeyVaultProvider(TokenCredential credential)
    {
        _proxy.Update(credential);

        if (Interlocked.CompareExchange(ref _isRegistered, 1, 0) == 0)
        {
            var azureKeyVaultProvider = new SqlColumnEncryptionAzureKeyVaultProvider(_proxy);
            SqlConnection.RegisterColumnEncryptionKeyStoreProviders(
                new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>(1, StringComparer.OrdinalIgnoreCase)
                {
                    { SqlColumnEncryptionAzureKeyVaultProvider.ProviderName, azureKeyVaultProvider }
                }
            );
        }
    }

    private sealed class ProxyCredential : TokenCredential
    {
        private TokenCredential? _inner;

        public void Update(TokenCredential credential) => _inner = credential;

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => _inner!.GetToken(requestContext, cancellationToken);

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => _inner!.GetTokenAsync(requestContext, cancellationToken);
    }
}