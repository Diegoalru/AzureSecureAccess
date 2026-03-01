using Azure;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Secrets;
using Moq;

namespace AzureSecureAccess.Tests.Secrets;

public class KeyVaultSecretProviderTests
{
    private readonly Mock<SecretClient> _mockSecretClient;
    private readonly KeyVaultSecretProvider _provider;

    public KeyVaultSecretProviderTests()
    {
        _mockSecretClient = new Mock<SecretClient>();
        _provider = new KeyVaultSecretProvider(_mockSecretClient.Object);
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
        _mockSecretClient.Verify(c => c.SetSecretAsync(secretName, secretValue, It.IsAny<CancellationToken>()), Times.Once);
    }
}
