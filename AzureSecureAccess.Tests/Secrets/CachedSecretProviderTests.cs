using AzureSecureAccess.Secrets;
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

        Assert.Contains("retornó null", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetSecretVersionValueAsync_ThrowsWhenInnerReturnsNull()
    {
        var inner = new NullSecretProvider();
        using var provider = new CachedSecretProvider(inner, TimeSpan.FromMinutes(5));

        var exception =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                provider.GetSecretVersionValueAsync("missing", "v1"));

        Assert.Contains("retornó null", exception.Message, StringComparison.OrdinalIgnoreCase);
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
        inner.Setup(r => r.GetSecretValueAsync("slow")).Returns(slow.Task);
        inner.Setup(r => r.GetSecretValueAsync("fast")).ReturnsAsync("fast-value");
        using var provider = new CachedSecretProvider(inner.Object);

        var pending = provider.GetSecretValueAsync("slow");

        Assert.Equal("fast-value", await provider.GetSecretValueAsync("fast").WaitAsync(TimeSpan.FromSeconds(10)));
        slow.SetResult("slow-value");
        Assert.Equal("slow-value", await pending);
    }

    private sealed class CountingSecretProvider(string value) : ISecretReader
    {
        public int ValueCalls { get; private set; }
        public int VersionCalls { get; private set; }

        public Task<string> GetSecretValueAsync(string secretName)
        {
            ValueCalls++;
            return Task.FromResult(value);
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        {
            VersionCalls++;
            return Task.FromResult(value);
        }
    }

    private sealed class NullSecretProvider : ISecretReader
    {
        public Task<string> GetSecretValueAsync(string secretName)
        {
            return Task.FromResult<string>(null!);
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        {
            return Task.FromResult<string>(null!);
        }
    }

    private sealed class SlowCountingSecretProvider(string value, TimeSpan delay) : ISecretReader
    {
        private int _valueCalls;
        public int ValueCalls => _valueCalls;

        public async Task<string> GetSecretValueAsync(string secretName)
        {
            Interlocked.Increment(ref _valueCalls);
            await Task.Delay(delay);
            return value;
        }

        public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        {
            return Task.FromResult(value);
        }
    }
}