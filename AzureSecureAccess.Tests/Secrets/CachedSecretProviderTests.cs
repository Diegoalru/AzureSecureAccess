using Azure;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;

namespace AzureSecureAccess.Tests.Secrets;

public class CachedSecretProviderTests
{
    [Fact]
    public async Task GetSecretValueAsync_CachesValue()
    {
        var inner = new CountingSecretProvider("secret-value");
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        var first = await provider.GetSecretValueAsync("my-secret");
        var second = await provider.GetSecretValueAsync("my-secret");

        Assert.Equal("secret-value", first);
        Assert.Equal("secret-value", second);
        Assert.Equal(1, inner.ValueCalls);
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_CachesValue()
    {
        var inner = new CountingSecretProvider("version-value");
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        var first = await provider.GetSecretVersionValueAsync("my-secret", "v1");
        var second = await provider.GetSecretVersionValueAsync("my-secret", "v1");

        Assert.Equal("version-value", first);
        Assert.Equal("version-value", second);
        Assert.Equal(1, inner.VersionCalls);
    }

    [Fact]
    public async Task GetSecretValueAsync_ThrowsWhenInnerReturnsNull()
    {
        var inner = new NullSecretProvider();
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        var exception =
            await Assert.ThrowsAsync<InvalidOperationException>(() => provider.GetSecretValueAsync("missing"));

        Assert.Contains("returned null", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_ThrowsWhenInnerReturnsNull()
    {
        var inner = new NullSecretProvider();
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        var exception =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                provider.GetSecretVersionValueAsync("missing", "v1"));

        Assert.Contains("returned null", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetSecretValueAsync_DifferentNames_DoNotShareCache()
    {
        var inner = new CountingSecretProvider("value");
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        await provider.GetSecretValueAsync("secret-a");
        await provider.GetSecretValueAsync("secret-b");

        Assert.Equal(2, inner.ValueCalls);
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_DifferentVersions_DoNotShareCache()
    {
        var inner = new CountingSecretProvider("value");
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        await provider.GetSecretVersionValueAsync("secret", "v1");
        await provider.GetSecretVersionValueAsync("secret", "v2");

        Assert.Equal(2, inner.VersionCalls);
    }

    [Fact]
    public async Task GetSecretValueAsync_ConcurrentCalls_OnlyCallsInnerOnce()
    {
        var inner = new SlowCountingSecretProvider("concurrent-value", delay: TimeSpan.FromMilliseconds(100));
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        // Launch 10 concurrent requests for the same secret
        var tasks = Enumerable.Range(0, 10)
            .Select(_ => provider.GetSecretValueAsync("same-secret"))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.All(results, r => Assert.Equal("concurrent-value", r));
        Assert.Equal(1, inner.ValueCalls);
    }

    [Fact]
    public async Task GetSecretValueAsync_SlowSecret_DoesNotBlockOthers()
    {
        var slow = new TaskCompletionSource<string>();
        var inner = new Mock<ISecretReader>();
        inner.Setup(r => r.GetSecretValueAsync("slow", It.IsAny<CancellationToken>())).Returns(slow.Task);
        inner.Setup(r => r.GetSecretValueAsync("fast", It.IsAny<CancellationToken>())).ReturnsAsync("fast-value");
        using var provider = new CachedSecretProvider(inner.Object);

        var pending = provider.GetSecretValueAsync("slow");

        Assert.Equal("fast-value", await provider.GetSecretValueAsync("fast").WaitAsync(TimeSpan.FromSeconds(10)));
        slow.SetResult("slow-value");
        Assert.Equal("slow-value", await pending);
    }

    [Fact]
    public async Task SharedCache_DifferentVaults_DoNotMixSecrets()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        using var a = WithSharedCache(CreateVaultReader("https://a.vault.azure.net/", "value-a").Reader, cache);
        using var b = WithSharedCache(CreateVaultReader("https://b.vault.azure.net/", "value-b").Reader, cache);

        Assert.Equal("value-a", await a.GetSecretValueAsync("same-name"));
        Assert.Equal("value-b", await b.GetSecretValueAsync("same-name"));
    }

    [Fact]
    public async Task SharedCache_SameVault_SharesEntries()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var second = CreateVaultReader("https://a.vault.azure.net", "second");
        using var a = WithSharedCache(CreateVaultReader("https://a.vault.azure.net/", "first").Reader, cache);
        using var b = WithSharedCache(second.Reader, cache);

        await a.GetSecretValueAsync("name");

        Assert.Equal("first", await b.GetSecretValueAsync("name"));
        second.Client.Verify(c => c.GetSecretAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task SharedCache_CustomReaders_ShareEntriesOnlyWhenTheSameObject()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var inner = new CountingSecretProvider("one");
        using var a = WithSharedCache(inner, cache);
        using var sameReader = WithSharedCache(inner, cache);
        using var otherReader = WithSharedCache(new CountingSecretProvider("two"), cache);

        await a.GetSecretValueAsync("name");
        await sameReader.GetSecretValueAsync("name");

        Assert.Equal(1, inner.ValueCalls);
        Assert.Equal("two", await otherReader.GetSecretValueAsync("name"));
    }

    [Fact]
    public async Task SharedCache_WithSizeLimit_CountsEachValueAsOne()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions { SizeLimit = 1 });
        var inner = new CountingSecretProvider("value");
        using var provider = WithSharedCache(inner, cache);

        await provider.GetSecretValueAsync("a");
        await provider.GetSecretValueAsync("a");
        Assert.Equal(1, inner.ValueCalls);

        // It does not fit, but it is still read.
        Assert.Equal("value", await provider.GetSecretValueAsync("b"));
    }

    private static CachedSecretProvider WithSharedCache(ISecretReader reader, IMemoryCache cache)
        => new(reader, cache, null, NullLogger<CachedSecretProvider>.Instance);

    private static (KeyVaultSecretProvider Reader, Mock<SecretClient> Client) CreateVaultReader(string vaultUri, string value)
    {
        var client = new Mock<SecretClient>();
        client.SetupGet(c => c.VaultUri).Returns(new Uri(vaultUri));
        client.Setup(c => c.GetSecretAsync(It.IsAny<string>(), null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(new KeyVaultSecret("name", value), Mock.Of<Response>()));
        return (new KeyVaultSecretProvider(client.Object), client);
    }

    [Fact]
    public async Task Remove_ForgetsOnlyTheLatestValueOfThatSecret()
    {
        var inner = new CountingSecretProvider("value");
        using var provider = new CachedSecretProvider(inner);
        await provider.GetSecretValueAsync("a");
        await provider.GetSecretValueAsync("b");
        await provider.GetSecretVersionValueAsync("a", "v1");

        provider.Remove("a");
        await provider.GetSecretValueAsync("a");
        await provider.GetSecretValueAsync("b");
        await provider.GetSecretVersionValueAsync("a", "v1");

        Assert.Equal(3, inner.ValueCalls);
        Assert.Equal(1, inner.VersionCalls);
    }

    [Fact]
    public async Task RefreshAsync_ReadsAgainOnlyWhenTheValueIsRejectedAndOld()
    {
        var clock = new ManualClock();
        var inner = new Mock<ISecretReader>();
        inner.SetupSequence(r => r.GetSecretValueAsync("s", It.IsAny<CancellationToken>()))
            .ReturnsAsync("old").ReturnsAsync("new");
        using var provider = new CachedSecretProvider(inner.Object) { Clock = clock };
        await provider.GetSecretValueAsync("s");

        Assert.Equal("old", await provider.RefreshAsync("s", "old", CancellationToken.None));
        clock.Advance(TimeSpan.FromSeconds(30));
        var refreshed = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(_ => Task.Run(() => provider.RefreshAsync("s", "old", CancellationToken.None))));

        Assert.All(refreshed, value => Assert.Equal("new", value));
        Assert.Equal("new", await provider.GetSecretValueAsync("s"));
        inner.Verify(r => r.GetSecretValueAsync("s", It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task RefreshAsync_WhenTheSecretDidNotChange_WaitsBeforeReadingAgain()
    {
        var clock = new ManualClock();
        var inner = new CountingSecretProvider("same");
        using var provider = new CachedSecretProvider(inner) { Clock = clock };
        await provider.GetSecretValueAsync("s");
        clock.Advance(TimeSpan.FromMinutes(1));

        for (var i = 0; i < 5; i++)
            Assert.Equal("same", await provider.RefreshAsync("s", "same", CancellationToken.None));

        Assert.Equal(2, inner.ValueCalls);
    }

    private sealed class CountingSecretProvider(string value) : ISecretReader
    {
        public int ValueCalls { get; private set; }
        public int VersionCalls { get; private set; }

        public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default)
        {
            ValueCalls++;
            return Task.FromResult(value);
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default)
        {
            VersionCalls++;
            return Task.FromResult(value);
        }
    }

    private sealed class NullSecretProvider : ISecretReader
    {
        public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default)
        {
            return Task.FromResult<string>(null!);
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default)
        {
            return Task.FromResult<string>(null!);
        }
    }

    private sealed class SlowCountingSecretProvider(string value, TimeSpan delay) : ISecretReader
    {
        private int _valueCalls;
        public int ValueCalls => _valueCalls;

        public async Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _valueCalls);
            await Task.Delay(delay);
            return value;
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(value);
        }
    }
}