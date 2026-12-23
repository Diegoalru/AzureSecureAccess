using Azure.Core;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Chooses how the application signs in to Azure.
/// </summary>
public interface ICredentialProvider
{
    /// <summary>
    ///     Creates the credential. Keep it and reuse it: each one has its own token cache.
    /// </summary>
    TokenCredential GetCredential();
}