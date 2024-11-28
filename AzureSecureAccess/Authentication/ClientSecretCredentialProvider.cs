using Azure.Core;
using Azure.Identity;

namespace AzureSecureAccess.Authentication;

public class ClientSecretCredentialProvider(string tenantId, string clientId, string clientSecret)
    : ICredentialProvider
{
    public TokenCredential GetCredential()
    {
        return new ClientSecretCredential(tenantId, clientId, clientSecret);
    }
}