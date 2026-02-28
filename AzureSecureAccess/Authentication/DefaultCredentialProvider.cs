using Azure.Core;
using Azure.Identity;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Uses <see cref="DefaultAzureCredential" /> which tries multiple credential types automatically.
///     Ideal for development and production flexibility.
/// </summary>
public class DefaultCredentialProvider : ICredentialProvider
{
    public TokenCredential GetCredential()
    {
        return new DefaultAzureCredential();
    }
}