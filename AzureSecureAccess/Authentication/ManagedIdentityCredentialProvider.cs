using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Provides a <see cref="ManagedIdentityCredential" /> for Azure resources with managed identity enabled.
/// </summary>
public class ManagedIdentityCredentialProvider(
    ManagedIdentityId? identityId = null,
    ILogger<ManagedIdentityCredentialProvider>? logger = null)
    : ICredentialProvider
{
    private readonly ILogger<ManagedIdentityCredentialProvider> _logger = logger ?? NullLogger<ManagedIdentityCredentialProvider>.Instance;

    /// <inheritdoc />
    public TokenCredential GetCredential()
    {
        var id = identityId ?? ManagedIdentityId.SystemAssigned;
        _logger.LogInformation("Authenticating with a managed identity (Id: {IdentityId}).", id);
        return new ManagedIdentityCredential(id);
    }
}