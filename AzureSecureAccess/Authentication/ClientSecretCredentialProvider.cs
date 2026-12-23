using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Signs in as an app registration with a client secret.
/// </summary>
public class ClientSecretCredentialProvider(
    string tenantId, 
    string clientId, 
    string clientSecret,
    ILogger<ClientSecretCredentialProvider>? logger = null)
    : ICredentialProvider
{
    private readonly ILogger<ClientSecretCredentialProvider> _logger = logger ?? NullLogger<ClientSecretCredentialProvider>.Instance;

    /// <inheritdoc />
    public TokenCredential GetCredential()
    {
        _logger.LogInformation("Authenticating with a client secret (ClientId: {ClientId}, TenantId: {TenantId}).", clientId, tenantId);
        return new ClientSecretCredential(tenantId, clientId, clientSecret);
    }
}