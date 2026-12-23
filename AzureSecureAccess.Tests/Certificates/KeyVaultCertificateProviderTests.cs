using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.Exceptions;
using Moq;
using Polly;
using Polly.Retry;

namespace AzureSecureAccess.Tests.Certificates;

public class KeyVaultCertificateProviderTests
{
    private readonly Mock<CertificateClient> _mockCertificateClient;
    private readonly Mock<SecretClient> _mockSecretClient;
    private readonly KeyVaultCertificateProvider _provider;

    public KeyVaultCertificateProviderTests()
    {
        _mockCertificateClient = new Mock<CertificateClient>();
        _mockSecretClient = new Mock<SecretClient>();

        var testPipeline = new ResiliencePipelineBuilder()
            .AddRetry(new RetryStrategyOptions
            {
                ShouldHandle = new PredicateBuilder().Handle<RequestFailedException>(ex => ex.Status == 429),
                MaxRetryAttempts = 2,
                Delay = TimeSpan.Zero
            })
            .Build();

        _provider = new KeyVaultCertificateProvider(_mockCertificateClient.Object, _mockSecretClient.Object,
            testPipeline);
    }

    [Fact]
    public async Task GetCertificateMetadataAsync_ThrowsKeyVaultAccessDeniedException_WhenStatus403()
    {
        // Arrange
        var certName = "forbidden-cert";
        _mockCertificateClient
            .Setup(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(403, "Forbidden"));

        // Act & Assert
        await Assert.ThrowsAsync<KeyVaultAccessDeniedException>(() =>
            _provider.GetCertificateMetadataAsync(certName));
    }

    [Fact]
    public async Task GetCertificateMetadataAsync_RetriesOnTransientError()
    {
        // Arrange
        var certName = "throttled-cert";
        var mockResponse = new Mock<Response<KeyVaultCertificateWithPolicy>>();

        _mockCertificateClient
            .SetupSequence(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(429, "Too Many Requests"))
            .ReturnsAsync(mockResponse.Object);

        // Act
        await _provider.GetCertificateMetadataAsync(certName);

        // Assert
        _mockCertificateClient.Verify(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task GetCertificateMetadataAsync_ThrowsKeyVaultCertificateNotFoundException_WhenStatus404()
    {
        // Arrange
        var certName = "missing-cert";
        _mockCertificateClient
            .Setup(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not Found"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<KeyVaultCertificateNotFoundException>(() =>
            _provider.GetCertificateMetadataAsync(certName));
        Assert.Equal(certName, ex.CertificateName);
    }

    [Fact]
    public async Task DownloadCertificateWithPrivateKeyAsync_ThrowsCertificateNotFoundException_WhenStatus404()
    {
        // Arrange — the first call inside DownloadCertificateWithPrivateKeyAsync
        // is to _certificateClient.GetCertificateAsync, so a 404 there should map correctly.
        var certName = "missing-cert";
        _mockCertificateClient
            .Setup(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not Found"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<KeyVaultCertificateNotFoundException>(() =>
            _provider.DownloadCertificateWithPrivateKeyAsync(certName));
        Assert.Equal(certName, ex.CertificateName);
    }

    [Fact]
    public async Task GetCertificateMetadataAsync_ThrowsInvalidOperationException_OnUnexpectedError()
    {
        // Arrange
        var certName = "error-cert";
        var noRetryPipeline = new ResiliencePipelineBuilder().Build();
        var certClient = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        var provider = new KeyVaultCertificateProvider(certClient.Object, secretClient.Object, noRetryPipeline);

        certClient
            .Setup(c => c.GetCertificateAsync(certName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("boom"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.GetCertificateMetadataAsync(certName));
        Assert.Contains("inesperado", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DownloadCertificateWithPrivateKeyAsync_Pem_ReturnsLeafWithUsablePrivateKey(bool useEcdsa)
    {
        using var source = CreateSelfSigned("CN=leaf", useEcdsa);
        using var issuer = CreateSelfSigned("CN=issuer", useEcdsa);
        using AsymmetricAlgorithm key = useEcdsa ? source.GetECDsaPrivateKey()! : source.GetRSAPrivateKey()!;
        var pem = string.Join('\n', key.ExportPkcs8PrivateKeyPem(), source.ExportCertificatePem(), issuer.ExportCertificatePem());
        SetupCertificateSecret("application/x-pem-file", pem);

        using var result = await _provider.DownloadCertificateWithPrivateKeyAsync("cert");

        Assert.Equal(source.Thumbprint, result.Thumbprint);
        AssertCanSign(source, result);
    }

    [Fact]
    public async Task DownloadCertificateWithPrivateKeyAsync_PemWithoutKey_ReturnsPublicCertificate()
    {
        using var source = CreateSelfSigned("CN=leaf", useEcdsa: false);
        SetupCertificateSecret("application/x-pem-file", source.ExportCertificatePem());

        using var result = await _provider.DownloadCertificateWithPrivateKeyAsync("cert");

        Assert.Equal(source.Thumbprint, result.Thumbprint);
        Assert.False(result.HasPrivateKey);
    }

    [Fact]
    public async Task DownloadCertificateWithPrivateKeyAsync_Pkcs12_ReturnsUsablePrivateKey()
    {
        using var source = CreateSelfSigned("CN=leaf", useEcdsa: false);
        SetupCertificateSecret("application/x-pkcs12", Convert.ToBase64String(source.Export(X509ContentType.Pkcs12)));

        using var result = await _provider.DownloadCertificateWithPrivateKeyAsync("cert");

        AssertCanSign(source, result);
    }

    private void SetupCertificateSecret(string contentType, string value)
    {
        var certificate = CertificateModelFactory.KeyVaultCertificateWithPolicy(
            CertificateModelFactory.CertificateProperties(name: "cert"),
            secretId: new Uri("https://vault.vault.azure.net/secrets/cert/version"));
        _mockCertificateClient
            .Setup(c => c.GetCertificateAsync("cert", It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(certificate, Mock.Of<Response>()));

        var secret = new KeyVaultSecret("cert", value);
        secret.Properties.ContentType = contentType;
        _mockSecretClient
            .Setup(c => c.GetSecretAsync("cert", null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(secret, Mock.Of<Response>()));
    }

    private static X509Certificate2 CreateSelfSigned(string subject, bool useEcdsa)
    {
        var now = DateTimeOffset.UtcNow;
        if (useEcdsa)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256)
                .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        }

        using var rsa = RSA.Create(2048);
        return new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    private static void AssertCanSign(X509Certificate2 expected, X509Certificate2 actual)
    {
        Assert.True(actual.HasPrivateKey);
        byte[] data = [1, 2, 3];

        if (actual.GetECDsaPrivateKey() is { } ecdsa)
        {
            using (ecdsa)
            using (var publicKey = expected.GetECDsaPublicKey()!)
                Assert.True(publicKey.VerifyData(data, ecdsa.SignData(data, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256));
            return;
        }

        using var rsa = actual.GetRSAPrivateKey()!;
        using var rsaPublicKey = expected.GetRSAPublicKey()!;
        var signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(rsaPublicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}
