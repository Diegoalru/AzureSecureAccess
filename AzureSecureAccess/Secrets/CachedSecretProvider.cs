using Microsoft.Extensions.Caching.Memory;

namespace AzureSecureAccess.Secrets;

/// <summary>
///     Decorator that caches secret values in memory to reduce Key Vault API calls.
/// </summary>
public class CachedSecretProvider(ISecretProvider inner, TimeSpan? cacheDuration = null)
    : ISecretProvider, IDisposable
{
    private readonly MemoryCache _cache = new(new MemoryCacheOptions());
    private readonly TimeSpan _cacheDuration = cacheDuration ?? TimeSpan.FromMinutes(45);

    public void Dispose()
    {
        _cache.Dispose();
        GC.SuppressFinalize(this);
    }

    public async Task<string> GetSecretValueAsync(string secretName)
    {
        return await _cache.GetOrCreateAsync(
            $"secret:{secretName}",
            async entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = _cacheDuration;
                return await inner.GetSecretValueAsync(secretName);
            }) ?? throw new InvalidOperationException($"El secreto '{secretName}' retornó null.");
    }

    public async Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
    {
        return await _cache.GetOrCreateAsync(
            $"secret:{secretName}:{secretVersion}",
            async entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = _cacheDuration;
                return await inner.GetSecretVersionValueAsync(secretName, secretVersion);
            }) ?? throw new InvalidOperationException(
            $"El secreto '{secretName}' versión '{secretVersion}' retornó null.");
    }
}