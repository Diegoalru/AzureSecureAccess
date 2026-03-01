using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Authentication;

public class CertificateCredentialProvider(
    string tenantId, 
    string clientId, 
    X509Certificate2 certificate,
    ILogger<CertificateCredentialProvider>? logger = null)
    : ICredentialProvider
{
    private readonly ILogger<CertificateCredentialProvider> _logger = logger ?? NullLogger<CertificateCredentialProvider>.Instance;

    public TokenCredential GetCredential()
    {
        _logger.LogInformation("Utilizando Certificado para la autenticación (ClientId: {ClientId}, TenantId: {TenantId}, Thumbprint: {Thumbprint}).", 
            clientId, tenantId, certificate.Thumbprint);
        return new ClientCertificateCredential(tenantId, clientId, certificate);
    }
}