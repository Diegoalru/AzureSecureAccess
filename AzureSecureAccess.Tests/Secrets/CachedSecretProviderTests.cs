using AzureSecureAccess.Secrets;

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

    private sealed class CountingSecretProvider(string value) : ISecretProvider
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

    private sealed class NullSecretProvider : ISecretProvider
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
}