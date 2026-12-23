using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

/// <summary>
///     Signs in as an app registration with a certificate, which needs its private key.
/// </summary>
public class CertificateCredentialProvider(
    string tenantId, 
    string clientId, 
    X509Certificate2 certificate,
    ILogger<CertificateCredentialProvider>? logger = null)
    : ICredentialProvider
{
    private readonly ILogger<CertificateCredentialProvider> _logger = logger ?? NullLogger<CertificateCredentialProvider>.Instance;

    /// <inheritdoc />
    public TokenCredential GetCredential()
    {
        _logger.LogInformation("Authenticating with a certificate (ClientId: {ClientId}, TenantId: {TenantId}, Thumbprint: {Thumbprint}).", 
            clientId, tenantId, certificate.Thumbprint);
        return new ClientCertificateCredential(tenantId, clientId, certificate);
    }
}