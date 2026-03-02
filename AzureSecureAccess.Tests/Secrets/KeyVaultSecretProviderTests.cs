using Azure;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using Moq;
using Polly;
using Polly.Retry;

namespace AzureSecureAccess.Tests.Secrets;

public class KeyVaultSecretProviderTests
{
    private readonly Mock<SecretClient> _mockSecretClient;
    private readonly KeyVaultSecretProvider _provider;

    public KeyVaultSecretProviderTests()
    {
        _mockSecretClient = new Mock<SecretClient>();

        // We use a fast retry policy for testing to avoid delays
        var testPipeline = new ResiliencePipelineBuilder()
            .AddRetry(new RetryStrategyOptions
            {
                ShouldHandle = new PredicateBuilder().Handle<RequestFailedException>(ex => ex.Status == 429),
                MaxRetryAttempts = 2,
                Delay = TimeSpan.Zero
            })
            .Build();

        _provider = new KeyVaultSecretProvider(_mockSecretClient.Object, testPipeline);
    }

    [Fact]
    public async Task GetSecretValueAsync_ReturnsValueFromClient()
    {
        // Arrange
        var secretName = "test-secret";
        var secretValue = "secret-value";
        var keyVaultSecret = new KeyVaultSecret(secretName, secretValue);

        var mockResponse = new Mock<Response<KeyVaultSecret>>();
        mockResponse.SetupGet(r => r.Value).Returns(keyVaultSecret);

        _mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);

        // Act
        var result = await _provider.GetSecretValueAsync(secretName);

        // Assert
        Assert.Equal(secretValue, result);
    }

    [Fact]
    public async Task GetSecretValueAsync_ThrowsKeyVaultSecretNotFoundException_WhenStatus404()
    {
        // Arrange
        var secretName = "missing-secret";
        _mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not Found"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() =>
            _provider.GetSecretValueAsync(secretName));
        Assert.Equal(secretName, ex.SecretName);
    }

    [Fact]
    public async Task GetSecretValueAsync_ThrowsKeyVaultAccessDeniedException_WhenStatus403()
    {
        // Arrange
        var secretName = "forbidden-secret";
        _mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(403, "Forbidden"));

        // Act & Assert
        await Assert.ThrowsAsync<KeyVaultAccessDeniedException>(() =>
            _provider.GetSecretValueAsync(secretName));
    }

    [Fact]
    public async Task GetSecretValueAsync_RetriesOnTransientError()
    {
        // Arrange
        var secretName = "throttled-secret";
        var secretValue = "eventual-value";
        var keyVaultSecret = new KeyVaultSecret(secretName, secretValue);
        var mockResponse = new Mock<Response<KeyVaultSecret>>();
        mockResponse.SetupGet(r => r.Value).Returns(keyVaultSecret);

        _mockSecretClient
            .SetupSequence(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(429, "Too Many Requests"))
            .ReturnsAsync(mockResponse.Object);

        // Act
        var result = await _provider.GetSecretValueAsync(secretName);

        // Assert
        Assert.Equal(secretValue, result);
        _mockSecretClient.Verify(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_ReturnsValueFromClient()
    {
        // Arrange
        var secretName = "test-secret";
        var secretVersion = "v1";
        var secretValue = "secret-value";
        var keyVaultSecret = new KeyVaultSecret(secretName, secretValue);

        var mockResponse = new Mock<Response<KeyVaultSecret>>();
        mockResponse.SetupGet(r => r.Value).Returns(keyVaultSecret);

        _mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, secretVersion, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);

        // Act
        var result = await _provider.GetSecretVersionValueAsync(secretName, secretVersion);

        // Assert
        Assert.Equal(secretValue, result);
    }

    [Fact]
    public async Task SetSecretValueAsync_CallsClient()
    {
        // Arrange
        var secretName = "test-secret";
        var secretValue = "new-value";

        var mockResponse = new Mock<Response<KeyVaultSecret>>();

        _mockSecretClient
            .Setup(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);

        // Act
        await _provider.SetSecretValueAsync(secretName, secretValue);

        // Assert
        _mockSecretClient.Verify(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task SetSecretValueAsync_RetriesOnTransientError()
    {
        // Arrange
        var secretName = "throttled-secret";
        var secretValue = "new-value";
        var mockResponse = new Mock<Response<KeyVaultSecret>>();

        _mockSecretClient
            .SetupSequence(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(429, "Too Many Requests"))
            .ReturnsAsync(mockResponse.Object);

        // Act
        await _provider.SetSecretValueAsync(secretName, secretValue);

        // Assert
        _mockSecretClient.Verify(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task DeleteSecretAsync_CallsClient()
    {
        // Arrange
        var secretName = "delete-me";
        var mockResponse = new Mock<Response<DeleteSecretOperation>>();

        _mockSecretClient
            .Setup(c => c.StartDeleteSecretAsync(secretName, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);

        // Act
        await _provider.DeleteSecretAsync(secretName);

        // Assert
        _mockSecretClient.Verify(c => c.StartDeleteSecretAsync(secretName, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task PurgeSecretAsync_CallsClient()
    {
        // Arrange
        var secretName = "purge-me";
        var mockResponse = new Mock<Response>();

        _mockSecretClient
            .Setup(c => c.PurgeDeletedSecretAsync(secretName, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);

        // Act
        await _provider.PurgeSecretAsync(secretName);

        // Assert
        _mockSecretClient.Verify(c => c.PurgeDeletedSecretAsync(secretName, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_ThrowsKeyVaultSecretNotFoundException_WhenStatus404()
    {
        // Arrange
        var secretName = "missing-secret";
        var secretVersion = "v1";
        _mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, secretVersion, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not Found"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() =>
            _provider.GetSecretVersionValueAsync(secretName, secretVersion));
        Assert.Equal(secretName, ex.SecretName);
    }

    [Fact]
    public async Task SetSecretValueAsync_ThrowsKeyVaultAccessDeniedException_WhenStatus403()
    {
        // Arrange
        var secretName = "forbidden-secret";
        var secretValue = "value";
        _mockSecretClient
            .Setup(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(403, "Forbidden"));

        // Act & Assert
        await Assert.ThrowsAsync<KeyVaultAccessDeniedException>(() =>
            _provider.SetSecretValueAsync(secretName, secretValue));
    }

    [Fact]
    public async Task DeleteSecretAsync_ThrowsKeyVaultSecretNotFoundException_WhenStatus404()
    {
        // Arrange
        var secretName = "missing-secret";
        _mockSecretClient
            .Setup(c => c.StartDeleteSecretAsync(secretName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not Found"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() =>
            _provider.DeleteSecretAsync(secretName));
        Assert.Equal(secretName, ex.SecretName);
    }

    [Fact]
    public async Task PurgeSecretAsync_ThrowsKeyVaultOperationException_WhenStatus409()
    {
        // Arrange
        var secretName = "conflict-secret";
        _mockSecretClient
            .Setup(c => c.PurgeDeletedSecretAsync(secretName, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(409, "Conflict"));

        // Act & Assert
        await Assert.ThrowsAsync<KeyVaultOperationException>(() =>
            _provider.PurgeSecretAsync(secretName));
    }

    [Fact]
    public async Task GetSecretValueAsync_ThrowsInvalidOperationException_OnUnexpectedException()
    {
        // Arrange — use a pipeline that does NOT retry on InvalidOperationException
        var noRetryPipeline = new ResiliencePipelineBuilder().Build();
        var client = new Mock<SecretClient>();
        var provider = new KeyVaultSecretProvider(client.Object, noRetryPipeline);

        client
            .Setup(c => c.GetSecretAsync("any", null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("boom"));

        // Act & Assert
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.GetSecretValueAsync("any"));
        Assert.Contains("inesperado", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.IsType<InvalidOperationException>(ex.InnerException);
    }
}
