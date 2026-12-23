using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using AzureSecureAccess.Observability;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Secrets;

/// <summary>
///     Decorator that caches secret values in memory to reduce Key Vault API calls.
/// </summary>
public class CachedSecretProvider : ISecretReader, IDisposable
{
    private static readonly TimeSpan MinRefreshInterval = TimeSpan.FromSeconds(30);

    private readonly IMemoryCache _cache;
    private readonly bool _ownsCache;
    private readonly TimeSpan _cacheDuration;
    private readonly ISecretReader _inner;
    private readonly object _source;
    private readonly ILogger<CachedSecretProvider> _logger;

    // One lock per secret, so a slow read only delays callers of that same secret. Never disposed: a read may still
    // be in flight, and without a wait handle there is nothing to release.
    private readonly ConcurrentDictionary<CacheKey, SemaphoreSlim> _locks = new();

    /// <summary>
    ///     Uses its own cache. Values are kept for 45 minutes unless another duration is given.
    /// </summary>
    public CachedSecretProvider(ISecretReader inner, TimeSpan? cacheDuration = null, ILogger<CachedSecretProvider>? logger = null)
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
    public CachedSecretProvider(ISecretReader inner, IMemoryCache cache, TimeSpan? cacheDuration = null,
        ILogger<CachedSecretProvider>? logger = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _source = GetSource(inner);
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _cacheDuration = cacheDuration ?? TimeSpan.FromMinutes(45);
        _logger = logger ?? NullLogger<CachedSecretProvider>.Instance;
        _ownsCache = false;
    }

    /// <summary>
    ///     Releases the cache, unless you provided it.
    /// </summary>
    public void Dispose()
    {
        if (_ownsCache)
        {
            _cache.Dispose();
        }
        GC.SuppressFinalize(this);
    }

    /// <summary>
    ///     Replaceable in tests.
    /// </summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <inheritdoc />
    public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default)
        => GetOrFetchAsync(secretName, null, null, cancellationToken);

    /// <inheritdoc />
    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default)
        => GetOrFetchAsync(secretName, secretVersion, null, cancellationToken);

    /// <summary>
    ///     Forgets the latest value of a secret, so the next read gets it from the source. Values read by version stay.
    /// </summary>
    /// <remarks>
    ///     Useful after writing the secret, or when the service that uses it rejects the cached value.
    /// </remarks>
    public void Remove(string secretName) => _cache.Remove(new CacheKey(_source, secretName, null));

    /// <summary>
    ///     Reads the secret again because the given value was rejected by whoever uses it.
    /// </summary>
    /// <remarks>
    ///     Returns the same value when it was read less than 30 seconds ago, so a wrong secret does not turn every
    ///     failure into a call to Key Vault.
    /// </remarks>
    internal Task<string> RefreshAsync(string secretName, string rejectedValue, CancellationToken cancellationToken)
        => GetOrFetchAsync(secretName, null, rejectedValue, cancellationToken);

    private async Task<string> GetOrFetchAsync(string secretName, string? secretVersion, string? rejectedValue,
        CancellationToken cancellationToken)
    {
        var versionLabel = secretVersion ?? "latest";
        var cacheKey = new CacheKey(_source, secretName, secretVersion);

        if (TryGetCached(cacheKey, rejectedValue, out var cachedValue))
        {
            Metrics.RecordCacheRead(isHit: true);
            _logger.LogDebug("Cache HIT for secret '{SecretName}' (version: {SecretVersion}).", secretName, versionLabel);
            return cachedValue;
        }

        var secretLock = _locks.GetOrAdd(cacheKey, _ => new SemaphoreSlim(1, 1));
        await secretLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (TryGetCached(cacheKey, rejectedValue, out cachedValue))
            {
                Metrics.RecordCacheRead(isHit: true);
                return cachedValue;
            }

            Metrics.RecordCacheRead(isHit: false);
            _logger.LogInformation("Cache MISS for secret '{SecretName}' (version: {SecretVersion}). Reading it from the source.",
                secretName, versionLabel);

            var value = secretVersion is null
                ? await _inner.GetSecretValueAsync(secretName, cancellationToken).ConfigureAwait(false)
                : await _inner.GetSecretVersionValueAsync(secretName, secretVersion, cancellationToken).ConfigureAwait(false);
            if (value == null)
            {
                throw new InvalidOperationException(secretVersion is null
                    ? $"Secret '{secretName}' returned null."
                    : $"Secret '{secretName}' version '{secretVersion}' returned null.");
            }

            _cache.Set(cacheKey, new CacheEntry(value, Clock.GetTimestamp()), _cacheDuration);
            _logger.LogDebug("Cached secret '{SecretName}' (version: {SecretVersion}) for {Duration}.",
                secretName, versionLabel, _cacheDuration);

            return value;
        }
        finally
        {
            secretLock.Release();
        }
    }

    private bool TryGetCached(CacheKey key, string? rejectedValue, [NotNullWhen(true)] out string? value)
    {
        value = null;
        if (!_cache.TryGetValue(key, out CacheEntry? entry) || entry is null)
            return false;
        if (entry.Value == rejectedValue && Clock.GetElapsedTime(entry.ReadAt) >= MinRefreshInterval)
            return false;

        value = entry.Value;
        return true;
    }

    private static object GetSource(ISecretReader reader) => reader switch
    {
        KeyVaultSecretProvider { VaultUri: { } vaultUri } => vaultUri,
        CachedSecretProvider cached => cached._source,
        _ => reader
    };

    // Not a record: its generated ToString would include the secret.
    private sealed class CacheEntry(string value, long readAt)
    {
        public string Value { get; } = value;
        public long ReadAt { get; } = readAt;
    }

    private sealed record CacheKey(object Source, string SecretName, string? SecretVersion);
}
