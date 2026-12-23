using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AzureSecureAccess.Certificates;

namespace AzureSecureAccess.Tests.Certificates;

public class LocalCertificateProviderTests
{
    [Fact]
    public void GetCertificate_ThrowsWhenFileDoesNotExist()
    {
        var provider = LocalCertificateProvider.FromFile("non-existent-cert.pfx");

        var exception = Assert.Throws<InvalidOperationException>(() => provider.GetCertificate());

        Assert.Contains("does not exist", exception.Message, StringComparison.OrdinalIgnoreCase);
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

    [Theory]
    [InlineData("cert.pfx", null)]
    [InlineData("cert.bin", null)] // The content decides, not the extension.
    [InlineData("cert.pfx", "p4ss")]
    public void FromFile_Pkcs12_LoadsUsablePrivateKey(string fileName, string? password)
    {
        using var source = CreateSelfSignedCertificate("CN=pfx");

        using var loaded = LoadFile(fileName, source.Export(X509ContentType.Pfx, password), password);

        AssertUsablePrivateKey(source, loaded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("p4ss")]
    public void FromFile_Pem_LoadsUsablePrivateKey(string? password)
    {
        using var source = CreateSelfSignedCertificate("CN=pem");

        using var loaded = LoadFile("cert.pem", CreatePem(source, password), password);

        AssertUsablePrivateKey(source, loaded);
    }

    [Fact]
    public void FromFile_EncryptedPemWithoutPassword_ReturnsPublicCertificate()
    {
        using var source = CreateSelfSignedCertificate("CN=pem");

        using var loaded = LoadFile("cert.pem", CreatePem(source, "p4ss"), null);

        Assert.Equal(source.Thumbprint, loaded.Thumbprint);
        Assert.False(loaded.HasPrivateKey);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FromFile_PublicCertificate_Loads(bool pem)
    {
        using var source = CreateSelfSignedCertificate("CN=public");
        var content = pem ? Encoding.ASCII.GetBytes(source.ExportCertificatePem()) : source.Export(X509ContentType.Cert);

        using var loaded = LoadFile("cert.cer", content, null);

        Assert.Equal(source.Thumbprint, loaded.Thumbprint);
        Assert.False(loaded.HasPrivateKey);
    }

    [Fact]
    public void FromFile_WrongPassword_Throws()
    {
        using var source = CreateSelfSignedCertificate("CN=pfx");

        var ex = Assert.Throws<InvalidOperationException>(
            () => LoadFile("cert.pfx", source.Export(X509ContentType.Pfx, "p4ss"), "other"));

        Assert.IsAssignableFrom<CryptographicException>(ex.InnerException);
    }

    private static byte[] CreatePem(X509Certificate2 certificate, string? password)
    {
        using var key = certificate.GetRSAPrivateKey()!;
        var keyPem = password is null
            ? key.ExportPkcs8PrivateKeyPem()
            : key.ExportEncryptedPkcs8PrivateKeyPem(password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));
        return Encoding.ASCII.GetBytes(certificate.ExportCertificatePem() + "\n" + keyPem);
    }

    private static X509Certificate2 LoadFile(string fileName, byte[] content, string? password)
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(directory.FullName, fileName);
            File.WriteAllBytes(path, content);
            var provider = password is null
                ? LocalCertificateProvider.FromFile(path)
                : LocalCertificateProvider.FromFile(path, password);
            return provider.GetCertificate();
        }
        finally
        {
            directory.Delete(true);
        }
    }

    private static void AssertUsablePrivateKey(X509Certificate2 expected, X509Certificate2 actual)
    {
        Assert.Equal(expected.Thumbprint, actual.Thumbprint);
        byte[] data = [1, 2, 3];
        using var key = actual.GetRSAPrivateKey()!;
        using var publicKey = expected.GetRSAPublicKey()!;
        var signature = key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Theory]
    [InlineData(StoreLocation.CurrentUser)]
    [InlineData(StoreLocation.LocalMachine)]
    public void FromStore_WhenTheCertificateIsMissing_Throws(StoreLocation location)
        => Assert.Throws<InvalidOperationException>(
            () => LocalCertificateProvider.FromStore(new string('0', 40), location).GetCertificate());

    [Fact]
    public async Task GetCertificateAsync_WithACorruptFile_Throws()
    {
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, "not a certificate");
            await Assert.ThrowsAsync<InvalidOperationException>(() => LocalCertificateProvider.FromFile(path).GetCertificateAsync(""));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
