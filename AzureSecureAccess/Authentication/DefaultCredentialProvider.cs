using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Uses <see cref="DefaultAzureCredential" /> which tries multiple credential types automatically.
///     Ideal for development and production flexibility.
/// </summary>
public class DefaultCredentialProvider(ILogger<DefaultCredentialProvider>? logger = null) : ICredentialProvider
{
    private readonly ILogger<DefaultCredentialProvider> _logger = logger ?? NullLogger<DefaultCredentialProvider>.Instance;

    /// <inheritdoc />
    public TokenCredential GetCredential()
    {
        _logger.LogInformation("Authenticating with DefaultAzureCredential.");
        return new DefaultAzureCredential();
    }
}