using Azure;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.Logging;
using Moq;

namespace AzureSecureAccess.Tests.Observability;

public class ObservabilityTests
{
    [Fact]
    public async Task KeyVaultSecretProvider_LogsOperationsWithoutSecrets()
    {
        // Arrange
        var mockLogger = new Mock<ILogger<KeyVaultSecretProvider>>();
        var mockSecretClient = new Mock<SecretClient>();
        var secretName = "MyTestSecret";
        var secretValue = "ThisIsASecretValue";
        
        var keyVaultSecret = new KeyVaultSecret(secretName, secretValue);
        var mockResponse = new Mock<Response<KeyVaultSecret>>();
        mockResponse.SetupGet(r => r.Value).Returns(keyVaultSecret);
        
        mockSecretClient
            .Setup(c => c.GetSecretAsync(secretName, null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(mockResponse.Object);
        
        var provider = new KeyVaultSecretProvider(mockSecretClient.Object, AzureSecureAccess.Resilience.ResiliencePipelineProvider.GetKeyVaultPipeline(), mockLogger.Object);

        // Act
        var result = await provider.GetSecretValueAsync(secretName);

        // Assert
        Assert.Equal(secretValue, result);
        
        // Verify Information level log occurred
        mockLogger.Verify(
            x => x.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains(secretName)),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.AtLeastOnce);

        // Verify secret value is NOT in logs (very basic check)
        mockLogger.Verify(
            x => x.Log(
                It.IsAny<LogLevel>(),
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains(secretValue)),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Never);
    }

    [Fact]
    public async Task CachedSecretProvider_LogsHitsAndMisses()
    {
        // Arrange
        var mockLogger = new Mock<ILogger<CachedSecretProvider>>();
        var mockInner = new Mock<ISecretReader>();
        var secretName = "CachedSecret";
        var secretValue = "Value";
        
        mockInner.Setup(x => x.GetSecretValueAsync(secretName, It.IsAny<CancellationToken>())).ReturnsAsync(secretValue);
        
        using var provider = new CachedSecretProvider(mockInner.Object, TimeSpan.FromMinutes(5), mockLogger.Object);

        // Act
        await provider.GetSecretValueAsync(secretName); // Miss
        await provider.GetSecretValueAsync(secretName); // Hit

        // Assert
        // Verify MISS log (Information)
        mockLogger.Verify(
            x => x.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains("MISS")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);

        // Verify HIT log (Debug)
        mockLogger.Verify(
            x => x.Log(
                LogLevel.Debug,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains("HIT")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }
}