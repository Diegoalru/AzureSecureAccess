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
}
