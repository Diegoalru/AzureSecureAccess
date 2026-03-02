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

    public CachedSecretProvider(ISecretReader inner, TimeSpan? cacheDuration = null)
        : this(inner, cacheDuration, NullLogger<CachedSecretProvider>.Instance)
    {
    }

    public CachedSecretProvider(ISecretReader inner, TimeSpan? cacheDuration, ILogger<CachedSecretProvider> logger)
        : this(inner, new MemoryCache(new MemoryCacheOptions()), cacheDuration, logger)
    {
        _ownsCache = true;
    }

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

    public async Task<string> GetSecretValueAsync(string secretName)
    {
        var cacheKey = $"secret:{secretName}";
        
        if (_cache.TryGetValue(cacheKey, out _))
        {
            _logger.LogDebug("Cache HIT para el secreto '{SecretName}'.", secretName);
        }

        return await _cache.GetOrCreateAsync(cacheKey, async entry =>
        {
            _logger.LogInformation("Cache MISS para el secreto '{SecretName}'. Recuperando de la fuente.", secretName);
            entry.AbsoluteExpirationRelativeToNow = _cacheDuration;
            
            var value = await _inner.GetSecretValueAsync(secretName);
            
            if (value != null)
            {
                _logger.LogDebug("Secreto '{SecretName}' guardado en caché por {Duration}.", secretName, _cacheDuration);
            }
            
            return value ?? throw new InvalidOperationException($"El secreto '{secretName}' retornó null.");
        }) ?? throw new InvalidOperationException($"Fallo al obtener o crear el secreto '{secretName}' en el caché.");
    }

    public async Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
    {
        var cacheKey = $"secret:{secretName}:{secretVersion}";

        if (_cache.TryGetValue(cacheKey, out _))
        {
            _logger.LogDebug("Cache HIT para el secreto '{SecretName}' versión '{SecretVersion}'.", secretName, secretVersion);
        }

        return await _cache.GetOrCreateAsync(cacheKey, async entry =>
        {
            _logger.LogInformation("Cache MISS para el secreto '{SecretName}' versión '{SecretVersion}'. Recuperando de la fuente.", 
                secretName, secretVersion);
            entry.AbsoluteExpirationRelativeToNow = _cacheDuration;

            var value = await _inner.GetSecretVersionValueAsync(secretName, secretVersion);

            if (value != null)
            {
                _logger.LogDebug("Secreto '{SecretName}' versión '{SecretVersion}' guardado en caché por {Duration}.", 
                    secretName, secretVersion, _cacheDuration);
            }

            return value ?? throw new InvalidOperationException(
                $"El secreto '{secretName}' versión '{secretVersion}' retornó null.");
        }) ?? throw new InvalidOperationException($"Fallo al obtener o crear la versión '{secretVersion}' del secreto '{secretName}' en el caché.");
    }
}