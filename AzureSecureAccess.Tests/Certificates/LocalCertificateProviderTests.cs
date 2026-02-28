using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AzureSecureAccess.Certificates;

namespace AzureSecureAccess.Tests.Certificates;

public class LocalCertificateProviderTests
{
    [Fact]
    public void GetCertificate_ThrowsWhenFileDoesNotExist()
    {
        var provider = LocalCertificateProvider.FromFile("non-existent-cert.pfx");

        var exception = Assert.Throws<InvalidOperationException>(() => provider.GetCertificate());

        Assert.Contains("no existe", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void GetCertificate_LoadsFromFile()
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.pfx");
        try
        {
            var certificate = CreateSelfSignedCertificate("CN=LocalCertTest");
            File.WriteAllBytes(tempPath, certificate.Export(X509ContentType.Pfx));

            var provider = LocalCertificateProvider.FromFile(tempPath);
            var loaded = provider.GetCertificate();

            Assert.Equal("CN=LocalCertTest", loaded.Subject);
        }
        finally
        {
            if (File.Exists(tempPath))
                File.Delete(tempPath);
        }
    }

    private static X509Certificate2 CreateSelfSignedCertificate(string subjectName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
    }
}