using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Secrets;

/// <summary>
///     Decorator that caches secret values in memory to reduce Key Vault API calls.
/// </summary>
public class CachedSecretProvider : ISecretReader, IDisposable
{
    private readonly IMemoryCache _cache;
    private readonly bool _ownsCache;
    private readonly TimeSpan _cacheDuration;
    private readonly ISecretReader _inner;
    private readonly ILogger<CachedSecretProvider> _logger;

    // One lock per secret, so a slow read only delays callers of that same secret. Never disposed: a read may still
    // be in flight, and without a wait handle there is nothing to release.
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new();

    public CachedSecretProvider(ISecretReader inner, TimeSpan? cacheDuration = null)
        : this(inner, cacheDuration, NullLogger<CachedSecretProvider>.Instance)
    {
    }

    public CachedSecretProvider(ISecretReader inner, TimeSpan? cacheDuration, ILogger<CachedSecretProvider> logger)
        : this(inner, new MemoryCache(new MemoryCacheOptions()), cacheDuration, logger)
    {
        _ownsCache = true;
    }

    /// <summary>
    ///     Uses your own cache, which is not disposed with this instance.
    /// </summary>
    /// <remarks>
    ///     Entries are identified by secret name only. Do not share one cache between different vaults: secrets with
    ///     the same name would be mixed up.
    /// </remarks>
    public CachedSecretProvider(ISecretReader inner, IMemoryCache cache, TimeSpan? cacheDuration, ILogger<CachedSecretProvider> logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _cacheDuration = cacheDuration ?? TimeSpan.FromMinutes(45);
        _logger = logger ?? NullLogger<CachedSecretProvider>.Instance;
        _ownsCache = false;
    }

    public void Dispose()
    {
        if (_ownsCache)
        {
            _cache.Dispose();
        }
        GC.SuppressFinalize(this);
    }

    public Task<string> GetSecretValueAsync(string secretName)
        => GetSecretValueAsync(secretName, CancellationToken.None);

    public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken)
        => GetOrFetchAsync($"secret:{secretName}", secretName, null, cancellationToken);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        => GetSecretVersionValueAsync(secretName, secretVersion, CancellationToken.None);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken)
        => GetOrFetchAsync($"secret:{secretName}:{secretVersion}", secretName, secretVersion, cancellationToken);

    private async Task<string> GetOrFetchAsync(string cacheKey, string secretName, string? secretVersion, CancellationToken cancellationToken)
    {
        var versionLabel = secretVersion ?? "actual";

        if (_cache.TryGetValue(cacheKey, out string? cachedValue))
        {
            _logger.LogDebug("Cache HIT para el secreto '{SecretName}' (versión: {SecretVersion}).", secretName, versionLabel);
            return cachedValue!;
        }

        var secretLock = _locks.GetOrAdd(cacheKey, _ => new SemaphoreSlim(1, 1));
        await secretLock.WaitAsync(cancellationToken);
        try
        {
            if (_cache.TryGetValue(cacheKey, out cachedValue))
            {
                return cachedValue!;
            }

            _logger.LogInformation("Cache MISS para el secreto '{SecretName}' (versión: {SecretVersion}). Recuperando de la fuente.",
                secretName, versionLabel);

            var value = await _inner.ReadAsync(secretName, secretVersion, cancellationToken);
            if (value == null)
            {
                throw new InvalidOperationException(secretVersion is null
                    ? $"El secreto '{secretName}' retornó null."
                    : $"El secreto '{secretName}' versión '{secretVersion}' retornó null.");
            }

            _cache.Set(cacheKey, value, _cacheDuration);
            _logger.LogDebug("Secreto '{SecretName}' (versión: {SecretVersion}) guardado en caché por {Duration}.",
                secretName, versionLabel, _cacheDuration);

            return value;
        }
        finally
        {
            secretLock.Release();
        }
    }
}
