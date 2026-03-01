using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

public class ClientSecretCredentialProvider(
    string tenantId, 
    string clientId, 
    string clientSecret,
    ILogger<ClientSecretCredentialProvider>? logger = null)
    : ICredentialProvider
{
    private readonly ILogger<ClientSecretCredentialProvider> _logger = logger ?? NullLogger<ClientSecretCredentialProvider>.Instance;

    public TokenCredential GetCredential()
    {
        _logger.LogInformation("Utilizando ClientSecret para la autenticación (ClientId: {ClientId}, TenantId: {TenantId}).", clientId, tenantId);
        return new ClientSecretCredential(tenantId, clientId, clientSecret);
    }
}