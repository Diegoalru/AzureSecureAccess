using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using AzureSecureAccess.Exceptions;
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
    private static readonly TimeSpan MaxRetention = TimeSpan.FromDays(365);
    private static readonly TimeSpan OutageWait = TimeSpan.FromSeconds(10);

    private readonly IMemoryCache _cache;
    private readonly bool _ownsCache;
    private readonly TimeSpan _cacheDuration;
    private readonly TimeSpan _outageDuration;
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
    ///     instances that wrap the same object. If the cache has a <c>SizeLimit</c>, each value counts as 1.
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
    ///     How much longer an expired value can be used while Key Vault does not answer. Zero by default: never.
    /// </summary>
    /// <remarks>
    ///     Only for failures that may be gone later, e.g. no network or a 503. If Key Vault says that the secret does not
    ///     exist or access was denied, the value is forgotten. Meanwhile, Key Vault is tried again every 30 seconds.
    /// </remarks>
    public TimeSpan OutageDuration
    {
        get => _outageDuration;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            _outageDuration = value;
        }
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
            _logger.LogDebug("Cache HIT for secret '{SecretName}' (version: {SecretVersion}).", secretName, versionLabel);
            return cachedValue;
        }

        var secretLock = _locks.GetOrAdd(cacheKey, _ => new SemaphoreSlim(1, 1));
        await secretLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        string? result = "miss";
        try
        {
            if (TryGetCached(cacheKey, rejectedValue, out cachedValue))
            {
                result = null;
                return cachedValue;
            }

            _logger.LogInformation("Cache MISS for secret '{SecretName}' (version: {SecretVersion}). Reading it from the source.",
                secretName, versionLabel);

            var expired = FindExpired(cacheKey, rejectedValue);
            // With a value to fall back on, waiting for every retry of an unreachable vault makes no sense.
            using var limit = expired is null ? null : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit?.CancelAfter(OutageWait);
            // In a known outage, only this caller waits to see if it is over. The others keep using the value.
            if (expired is not null && expired.RetryAt != default)
                expired.RetryAt = Clock.GetUtcNow() + MinRefreshInterval;

            string value;
            try
            {
                value = await FetchAsync(secretName, secretVersion, limit?.Token ?? cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (expired is not null && !cancellationToken.IsCancellationRequested
                                       && (limit!.IsCancellationRequested || ex is KeyVaultException { IsFatal: false }))
            {
                expired.RetryAt = Clock.GetUtcNow() + MinRefreshInterval;
                result = "stale";
                _logger.LogWarning(ex, "Key Vault is not answering. Using the expired value of secret '{SecretName}' " +
                    "(version: {SecretVersion}), read at {ReadAt:u}.", secretName, versionLabel, expired.ReadAt);
                return expired.Value;
            }
            catch (Exception ex) when (expired is not null && !cancellationToken.IsCancellationRequested)
            {
                // It is not an outage, so nobody else can use the value.
                expired.RetryAt = default;
                // Key Vault did answer: the value must not come back in a later outage.
                if (ex is KeyVaultAccessDeniedException or KeyVaultSecretNotFoundException)
                    _cache.Remove(cacheKey);
                throw;
            }

            // A cache with SizeLimit rejects entries without a size.
            _cache.Set(cacheKey, new CacheEntry(value, Clock.GetTimestamp(), Clock.GetUtcNow(), _cacheDuration),
                new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = GetRetention(), Size = 1 });
            _logger.LogDebug("Cached secret '{SecretName}' (version: {SecretVersion}) for {Duration}.",
                secretName, versionLabel, _cacheDuration);

            return value;
        }
        finally
        {
            secretLock.Release();
            if (result is not null)
                Metrics.RecordCacheRead(result);
        }
    }

    private async Task<string> FetchAsync(string secretName, string? secretVersion, CancellationToken cancellationToken)
        => secretVersion is null
            ? await _inner.GetSecretValueAsync(secretName, cancellationToken).ConfigureAwait(false)
              ?? throw new InvalidOperationException($"Secret '{secretName}' returned null.")
            : await _inner.GetSecretVersionValueAsync(secretName, secretVersion, cancellationToken).ConfigureAwait(false)
              ?? throw new InvalidOperationException($"Secret '{secretName}' version '{secretVersion}' returned null.");

    private bool TryGetCached(CacheKey key, string? rejectedValue, [NotNullWhen(true)] out string? value)
    {
        value = null;
        if (!_cache.TryGetValue(key, out CacheEntry? entry) || entry is null)
            return false;

        if (!entry.IsExpired(Clock.GetUtcNow()))
        {
            if (entry.Value == rejectedValue && Clock.GetElapsedTime(entry.Timestamp) >= MinRefreshInterval)
                return false;
            Metrics.RecordCacheRead("hit");
        }
        else
        {
            // Key Vault failed a moment ago.
            if (FindExpired(key, rejectedValue) is null || Clock.GetUtcNow() >= entry.RetryAt)
                return false;
            Metrics.RecordCacheRead("stale");
        }

        value = entry.Value;
        return true;
    }

    /// <summary>
    ///     An expired value that can still be used if Key Vault does not answer.
    /// </summary>
    private CacheEntry? FindExpired(CacheKey key, string? rejectedValue)
        => _cache.TryGetValue(key, out CacheEntry? entry) && entry is not null && entry.Value != rejectedValue
           && entry.IsExpired(Clock.GetUtcNow()) && Clock.GetUtcNow() - entry.ReadAt - entry.Duration < _outageDuration
            ? entry
            : null;

    // The cache cannot keep anything for TimeSpan.MaxValue.
    private TimeSpan GetRetention() => _cacheDuration + (_outageDuration < MaxRetention ? _outageDuration : MaxRetention);

    private static object GetSource(ISecretReader reader) => reader switch
    {
        KeyVaultSecretProvider { VaultUri: { } vaultUri } => vaultUri,
        CachedSecretProvider cached => cached._source,
        _ => reader
    };

    // Not a record: its generated ToString would include the secret.
    private sealed class CacheEntry(string value, long timestamp, DateTimeOffset readAt, TimeSpan duration)
    {
        private long _retryAt;

        public string Value { get; } = value;
        public long Timestamp { get; } = timestamp;
        public DateTimeOffset ReadAt { get; } = readAt;
        public TimeSpan Duration { get; } = duration;

        /// <summary>
        ///     Until then, an outage is taken for granted. Read and written by several threads.
        /// </summary>
        public DateTimeOffset RetryAt
        {
            get => new(Interlocked.Read(ref _retryAt), TimeSpan.Zero);
            set => Interlocked.Exchange(ref _retryAt, value.UtcTicks);
        }

        public bool IsExpired(DateTimeOffset now) => now - ReadAt >= Duration;
    }

    private sealed record CacheKey(object Source, string SecretName, string? SecretVersion);
}
