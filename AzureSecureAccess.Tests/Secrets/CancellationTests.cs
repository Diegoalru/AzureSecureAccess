using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.Secrets;
using Moq;
using Polly;

namespace AzureSecureAccess.Tests.Secrets;

public class CancellationTests
{
    [Fact]
    public async Task KeyVaultSecretProvider_PropagatesCallerCancellationUnwrapped()
    {
        using var cts = new CancellationTokenSource();
        var client = new Mock<SecretClient>();
        client.Setup(c => c.GetSecretAsync("s", null, It.IsAny<CancellationToken>()))
            .Returns(async (string _, string _, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return (Response<KeyVaultSecret>)null!;
            });
        var provider = new KeyVaultSecretProvider(client.Object, ResiliencePipeline.Empty);

        var pending = provider.GetSecretValueAsync("s", cts.Token);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    [Fact]
    public async Task KeyVaultSecretProvider_WrapsCancellationNotRequestedByCaller()
    {
        var client = new Mock<SecretClient>();
        client.Setup(c => c.GetSecretAsync("s", null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new TaskCanceledException("network timeout"));
        var provider = new KeyVaultSecretProvider(client.Object, ResiliencePipeline.Empty);

        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.GetSecretValueAsync("s"));
    }

    [Fact]
    public async Task KeyVaultCertificateProvider_PropagatesCallerCancellationUnwrapped()
    {
        using var cts = new CancellationTokenSource();
        var client = new Mock<CertificateClient>();
        client.Setup(c => c.GetCertificateAsync("c", It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return (Response<KeyVaultCertificateWithPolicy>)null!;
            });
        ICertificateProvider provider = new KeyVaultCertificateProvider(
            client.Object, Mock.Of<SecretClient>(), ResiliencePipeline.Empty);

        var pending = provider.GetCertificateAsync("c", cts.Token);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    [Fact]
    public async Task CachedSecretProvider_CancellingOneCallerDoesNotBreakTheNext()
    {
        using var cts = new CancellationTokenSource();
        var inner = new Mock<ISecretReader>();
        inner.Setup(r => r.GetSecretValueAsync("s", cts.Token))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return "never";
            });
        inner.Setup(r => r.GetSecretValueAsync("s")).ReturnsAsync("value");
        using var provider = new CachedSecretProvider(inner.Object);

        var cancelled = provider.GetSecretValueAsync("s", cts.Token);
        var waiting = provider.GetSecretValueAsync("s");
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        Assert.Equal("value", await waiting);
    }

    [Fact]
    public async Task LegacyReaderWithoutTokenOverload_StillWorks()
    {
        ISecretReader reader = new LegacyReader();
        using var cts = new CancellationTokenSource();

        Assert.Equal("s", await reader.GetSecretValueAsync("s", cts.Token));

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.GetSecretValueAsync("s", cts.Token));
    }

    private sealed class LegacyReader : ISecretReader
    {
        public Task<string> GetSecretValueAsync(string secretName) => Task.FromResult(secretName);
        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion) => Task.FromResult(secretVersion);
    }
}
