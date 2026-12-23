using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Fluent builder to create a SQL connection with Always Encrypted via Azure Key Vault.
/// </summary>
public class SecureConnectionBuilder
{
    private TimeSpan? _cacheDuration;
    private string? _connectionString;
    private string? _connectionStringSecretName;
    private TokenCredential? _credential;
    private bool _enableCaching;
    private string? _keyVaultName;
    private ILoggerFactory? _loggerFactory;
    private readonly object _secretReaderLock = new();
    private ISecretReader? _cachedSecretReader;

    /// <summary>
    ///     Creates the reader that talks to Key Vault. Replaceable in unit tests.
    /// </summary>
    internal Func<string, TokenCredential, ILogger<KeyVaultSecretProvider>, ISecretReader> SecretReaderFactory { get; init; } =
        (keyVaultName, credential, logger) => new KeyVaultSecretProvider(keyVaultName, credential, logger);

    /// <summary>
    ///     Sets the Azure credential to use for Key Vault and Always Encrypted.
    /// </summary>
    public SecureConnectionBuilder WithCredential(ICredentialProvider provider)
    {
        _credential = provider.GetCredential();
        ResetCachedSecretReader();
        return this;
    }

    /// <summary>
    ///     Sets the SQL connection string directly. It takes precedence over one stored in Key Vault.
    /// </summary>
    public SecureConnectionBuilder WithConnectionString(string connectionString)
    {
        _connectionString = connectionString;
        return this;
    }

    /// <summary>
    ///     Retrieves the SQL connection string from a Key Vault secret at build time.
    /// </summary>
    public SecureConnectionBuilder WithConnectionStringFromKeyVault(string keyVaultName, string secretName)
    {
        _keyVaultName = keyVaultName;
        _connectionStringSecretName = secretName;
        ResetCachedSecretReader();
        return this;
    }

    /// <summary>
    ///     Enables in-memory caching for Key Vault secret retrieval.
    /// </summary>
    /// <remarks>
    ///     The cache belongs to this builder: keep and reuse the same instance across
    ///     <see cref="BuildAsync()" /> calls to benefit from it. Changing the credential, vault, cache
    ///     or logging configuration discards the cached value.
    /// </remarks>
    public SecureConnectionBuilder WithCaching(TimeSpan? cacheDuration = null)
    {
        _enableCaching = true;
        _cacheDuration = cacheDuration;
        ResetCachedSecretReader();
        return this;
    }

    /// <summary>
    ///     Sets the logger factory to enable observability in the connection building process.
    /// </summary>
    public SecureConnectionBuilder WithLoggerFactory(ILoggerFactory loggerFactory)
    {
        _loggerFactory = loggerFactory;
        ResetCachedSecretReader();
        return this;
    }

    /// <summary>
    ///     Builds the <see cref="SqlConnection" /> registering the Always Encrypted provider.
    /// </summary>
    /// <remarks>
    ///     This method will throw an <see cref="InvalidOperationException" /> if Key Vault resolution is required.
    ///     Use <see cref="BuildAsync()" /> instead for Key Vault scenarios to avoid deadlocks.
    /// </remarks>
    public SqlConnection Build()
    {
        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Iniciando construcción de SqlConnection.");

        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
        {
            logger.LogError("No se proporcionó ni connection string ni secreto de Key Vault.");
            throw new InvalidOperationException(
                "Debe proporcionar una connection string directa (WithConnectionString) " +
                "o una referencia a Key Vault (WithConnectionStringFromKeyVault).");
        }

        if (_connectionString is null)
        {
            logger.LogError("Se intentó usar Build() con Key Vault. Lanzando excepción para evitar Sync-over-Async.");
            throw new InvalidOperationException(
                "No se puede usar Build() cuando se requiere resolución de Key Vault. " +
                "Use BuildAsync() para evitar bloqueos mutuos (deadlocks).");
        }

        AlwaysEncryptedProvider.RegisterKeyVaultProvider(_credential);

        LogDirectConnectionString(logger);
        return new SqlConnection(_connectionString);
    }

    /// <summary>
    ///     Asynchronous version of <see cref="Build" /> that supports resolving secrets from Key Vault.
    /// </summary>
    public Task<SqlConnection> BuildAsync() => BuildAsync(CancellationToken.None);

    /// <inheritdoc cref="BuildAsync()" />
    public async Task<SqlConnection> BuildAsync(CancellationToken cancellationToken)
    {
        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Iniciando construcción asíncrona de SqlConnection.");

        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
        {
            logger.LogError("No se proporcionó ni connection string ni secreto de Key Vault.");
            throw new InvalidOperationException(
                "Debe proporcionar una connection string directa (WithConnectionString) " +
                "o una referencia a Key Vault (WithConnectionStringFromKeyVault).");
        }

        AlwaysEncryptedProvider.RegisterKeyVaultProvider(_credential);

        if (_connectionString is not null)
        {
            LogDirectConnectionString(logger);
            return new SqlConnection(_connectionString);
        }

        var resolvedConnectionString = await ResolveConnectionStringFromKeyVaultAsync(cancellationToken);
        logger.LogInformation("SqlConnection construida con éxito tras resolver secreto (asíncrono).");
        return new SqlConnection(resolvedConnectionString);
    }

    private void LogDirectConnectionString(ILogger logger)
    {
        logger.LogInformation("Utilizando connection string proporcionada directamente.");
        if (_connectionStringSecretName is not null)
            logger.LogWarning("Se ignora el secreto '{SecretName}' de Key Vault: la connection string directa tiene prioridad.",
                _connectionStringSecretName);
    }

    private async Task<string> ResolveConnectionStringFromKeyVaultAsync(CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(_keyVaultName);
        ArgumentException.ThrowIfNullOrWhiteSpace(_connectionStringSecretName);

        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Resolviendo connection string desde Key Vault '{VaultName}' (Secreto: '{SecretName}').", 
            _keyVaultName, _connectionStringSecretName);

        var provider = GetSecretReader(_keyVaultName, _credential!);
        return await provider.ReadAsync(_connectionStringSecretName, null, cancellationToken);
    }

    private ISecretReader GetSecretReader(string keyVaultName, TokenCredential credential)
    {
        if (!_enableCaching)
            return CreateSecretReader(keyVaultName, credential);

        lock (_secretReaderLock)
        {
            return _cachedSecretReader ??= new CachedSecretProvider(
                CreateSecretReader(keyVaultName, credential),
                _cacheDuration,
                _loggerFactory?.CreateLogger<CachedSecretProvider>() ?? NullLogger<CachedSecretProvider>.Instance);
        }
    }

    private ISecretReader CreateSecretReader(string keyVaultName, TokenCredential credential)
    {
        var logger = _loggerFactory?.CreateLogger<KeyVaultSecretProvider>() ?? NullLogger<KeyVaultSecretProvider>.Instance;
        return SecretReaderFactory(keyVaultName, credential, logger);
    }

    private void ResetCachedSecretReader()
    {
        // Not disposed: a concurrent BuildAsync may still be using it. It only holds managed memory.
        lock (_secretReaderLock)
        {
            _cachedSecretReader = null;
        }
    }
}
