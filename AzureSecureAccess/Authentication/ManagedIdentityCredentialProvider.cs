using Azure.Core;
using Azure.Identity;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Provides a <see cref="ManagedIdentityCredential" /> for Azure resources with managed identity enabled.
/// </summary>
public class ManagedIdentityCredentialProvider(ManagedIdentityId? identityId = null)
    : ICredentialProvider
{
    public TokenCredential GetCredential()
    {
        return new ManagedIdentityCredential(identityId ?? ManagedIdentityId.SystemAssigned);
    }
}