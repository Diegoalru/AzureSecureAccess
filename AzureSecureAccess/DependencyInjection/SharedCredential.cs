using Azure.Core;
using AzureSecureAccess.Authentication;

namespace AzureSecureAccess.DependencyInjection;

/// <summary>
///     One credential, and therefore one token cache, for every client in the container.
/// </summary>
internal sealed class SharedCredential(ICredentialProvider provider)
{
    public TokenCredential Value { get; } = provider.GetCredential();
}
