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
    private readonly object _source;
    private readonly ILogger<CachedSecretProvider> _logger;

    // One lock per secret, so a slow read only delays callers of that same secret. Never disposed: a read may still
    // be in flight, and without a wait handle there is nothing to release.
    private readonly ConcurrentDictionary<CacheKey, SemaphoreSlim> _locks = new();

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
    ///     Several instances can share one cache. Those reading the same Key Vault share its entries, whatever their
    ///     credentials; different vaults never mix. Any other <see cref="ISecretReader" /> only shares entries with
    ///     instances that wrap the same object.
    /// </remarks>
    public CachedSecretProvider(ISecretReader inner, IMemoryCache cache, TimeSpan? cacheDuration, ILogger<CachedSecretProvider> logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _source = GetSource(inner);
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
        => GetOrFetchAsync(secretName, null, cancellationToken);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        => GetSecretVersionValueAsync(secretName, secretVersion, CancellationToken.None);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken)
        => GetOrFetchAsync(secretName, secretVersion, cancellationToken);

    private async Task<string> GetOrFetchAsync(string secretName, string? secretVersion, CancellationToken cancellationToken)
    {
        var versionLabel = secretVersion ?? "actual";
        var cacheKey = new CacheKey(_source, secretName, secretVersion);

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

    private static object GetSource(ISecretReader reader) => reader switch
    {
        KeyVaultSecretProvider { VaultUri: { } vaultUri } => vaultUri,
        CachedSecretProvider cached => cached._source,
        _ => reader
    };

    private sealed record CacheKey(object Source, string SecretName, string? SecretVersion);
}
