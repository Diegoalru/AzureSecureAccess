using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using Moq;

namespace AzureSecureAccess.Tests.Observability;

public class MetricsTests
{
    private readonly Mock<SecretClient> _secrets = new();
    private readonly Mock<CertificateClient> _certificates = new();

    [Fact]
    public async Task CacheAndKeyVault_AreMeasuredWithoutNames()
    {
        _secrets.Setup(c => c.GetSecretAsync("private-name", null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(new KeyVaultSecret("private-name", "private-value"), Mock.Of<Response>()));
        using var cache = new CachedSecretProvider(new KeyVaultSecretProvider(_secrets.Object));
        using var metrics = new MetricsRecorder();

        await cache.GetSecretValueAsync("private-name");
        await cache.GetSecretValueAsync("private-name");

        Assert.Equal(
            ["secret_cache.reads result=miss", "key_vault.duration kind=secret operation=read", "secret_cache.reads result=hit"],
            metrics.Entries);
    }

    [Fact]
    public async Task ConcurrentReads_CountOneMiss()
    {
        var source = new TaskCompletionSource<string>();
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("name", It.IsAny<CancellationToken>())).Returns(source.Task);
        using var cache = new CachedSecretProvider(reader.Object);
        using var metrics = new MetricsRecorder();

        var reads = Enumerable.Range(0, 5).Select(_ => cache.GetSecretValueAsync("name")).ToArray();
        source.SetResult("value");
        await Task.WhenAll(reads);

        Assert.Equal(1, metrics.Entries.Count(e => e == "secret_cache.reads result=miss"));
        Assert.Equal(4, metrics.Entries.Count(e => e == "secret_cache.reads result=hit"));
    }

    [Fact]
    public async Task Failures_SayTheirType()
    {
        _secrets.Setup(c => c.GetSecretAsync(It.IsAny<string>(), null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(403, "private-message"));
        _certificates.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new TaskCanceledException());
        var certificates = new KeyVaultCertificateProvider(_certificates.Object, _secrets.Object);
        using var metrics = new MetricsRecorder();

        await Assert.ThrowsAsync<KeyVaultAccessDeniedException>(() => new KeyVaultSecretProvider(_secrets.Object).GetSecretValueAsync("name"));
        await Assert.ThrowsAnyAsync<Exception>(() => certificates.GetCertificateMetadataAsync("name"));
        await Assert.ThrowsAnyAsync<Exception>(() => certificates.GetCertificateAsync("name"));

        Assert.Equal(
        [
            "key_vault.duration kind=secret operation=read error.type=403",
            "key_vault.duration kind=certificate operation=read error.type=canceled",
            "key_vault.duration kind=certificate operation=download error.type=canceled"
        ], metrics.Entries);
    }
}
