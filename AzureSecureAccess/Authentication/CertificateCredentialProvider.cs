using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Azure.Identity;

namespace AzureSecureAccess.Authentication;

public class CertificateCredentialProvider(string tenantId, string clientId, X509Certificate2 certificate)
    : ICredentialProvider
{   
    public TokenCredential GetCredential()
    {
        return new ClientCertificateCredential(tenantId, clientId, certificate);
    }
}