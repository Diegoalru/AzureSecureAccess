using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure.Identity;
using AzureSecureAccess.Authentication;

namespace AzureSecureAccess.Tests.Authentication;

public class AuthenticationTests
{
    [Fact]
    public void CertificateCredentialProvider_ReturnsClientCertificateCredential()
    {
        using var certificate = CreateSelfSignedCertificate("CN=TestCert");
        var provider = new CertificateCredentialProvider("tenant-id", "client-id", certificate);

        var credential = provider.GetCredential();

        Assert.IsType<ClientCertificateCredential>(credential);
    }

    [Fact]
    public void ClientSecretCredentialProvider_ReturnsClientSecretCredential()
    {
        var provider = new ClientSecretCredentialProvider("tenant-id", "client-id", "client-secret");

        var credential = provider.GetCredential();

        Assert.IsType<ClientSecretCredential>(credential);
    }

    [Fact]
    public void DefaultCredentialProvider_ReturnsDefaultAzureCredential()
    {
        var provider = new DefaultCredentialProvider();

        var credential = provider.GetCredential();

        Assert.IsType<DefaultAzureCredential>(credential);
    }

    [Fact]
    public void ManagedIdentityCredentialProvider_WithoutId_ReturnsManagedIdentityCredential()
    {
        var provider = new ManagedIdentityCredentialProvider();

        var credential = provider.GetCredential();

        Assert.IsType<ManagedIdentityCredential>(credential);
    }

    [Fact]
    public void ManagedIdentityCredentialProvider_WithExplicitId_ReturnsManagedIdentityCredential()
    {
        var provider = new ManagedIdentityCredentialProvider(
            ManagedIdentityId.FromUserAssignedClientId("some-client-id"));

        var credential = provider.GetCredential();

        Assert.IsType<ManagedIdentityCredential>(credential);
    }

    private static X509Certificate2 CreateSelfSignedCertificate(string subjectName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
    }
}

