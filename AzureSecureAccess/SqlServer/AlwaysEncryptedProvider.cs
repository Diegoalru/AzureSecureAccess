using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Registers the Azure Key Vault provider for Always Encrypted for the whole process.
/// </summary>
/// <remarks>
///     Meant for connections created by other code, e.g. an ORM. <see cref="SecureConnectionBuilder" /> and
///     <see cref="ISecureSqlConnectionFactory" /> do not need it: they set the provider on each connection, which takes
///     precedence over this one.
/// </remarks>
public static class AlwaysEncryptedProvider
{
    private static readonly Registration Current = new(credential =>
        SqlConnection.RegisterColumnEncryptionKeyStoreProviders(
            new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>(1, StringComparer.OrdinalIgnoreCase)
            {
                { SqlColumnEncryptionAzureKeyVaultProvider.ProviderName, new SqlColumnEncryptionAzureKeyVaultProvider(credential) }
            }));

    /// <summary>
    ///     Registers the provider the first time; later calls only replace the credential.
    /// </summary>
    /// <remarks>
    ///     The credential is shared by the whole process: the last one registered is used by every connection.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///     The application already registered its own column encryption providers, which SqlClient allows only once.
    /// </exception>
    public static void RegisterKeyVaultProvider(TokenCredential credential) => Current.Register(credential);

    internal sealed class Registration(Action<TokenCredential> register)
    {
        private readonly object _lock = new();
        private readonly ProxyCredential _proxy = new();
        private bool _isRegistered;

        internal void Register(TokenCredential credential)
        {
            ArgumentNullException.ThrowIfNull(credential);

            lock (_lock)
            {
                _proxy.Update(credential);
                if (_isRegistered)
                    return;

                try
                {
                    register(_proxy);
                }
                catch (InvalidOperationException ex)
                {
                    throw new InvalidOperationException(
                        "Could not register the Azure Key Vault provider for Always Encrypted: the application already registered " +
                        "its own providers and SqlClient allows that only once.", ex);
                }

                _isRegistered = true;
            }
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
