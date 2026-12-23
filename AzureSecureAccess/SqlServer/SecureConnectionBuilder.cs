using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Fluent builder to create a SQL connection with Always Encrypted via Azure Key Vault.
/// </summary>
/// <remarks>
///     Each builder uses its own credential, so several can coexist with different identities. Keep and reuse the
///     instance: it holds the cached connection string and column encryption keys.
/// </remarks>
public class SecureConnectionBuilder
{
    private TimeSpan? _cacheDuration;
    private string? _connectionString;
    private string? _connectionStringSecretName;
    private TokenCredential? _credential;
    private bool _enableCaching;
    private string? _keyVaultName;
    private ILoggerFactory? _loggerFactory;
    private bool _enableAlwaysEncrypted;
    private EncryptedConnectionFactory? _connectionFactory;
    private readonly object _secretReaderLock = new();
    private ISecretReader? _cachedSecretReader;

    /// <summary>
    ///     Creates the reader that talks to Key Vault. Replaceable in unit tests.
    /// </summary>
    internal Func<string, TokenCredential, ILogger<KeyVaultSecretProvider>, ISecretReader> SecretReaderFactory { get; init; } =
        (keyVaultName, credential, logger) => new KeyVaultSecretProvider(keyVaultName, credential, logger);

    /// <summary>
    ///     Creates the provider that unwraps the column encryption keys. Replaceable in tests.
    /// </summary>
    internal Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider> KeyStoreProviderFactory { get; init; } =
        credential => new SqlColumnEncryptionAzureKeyVaultProvider(credential);

    /// <summary>
    ///     Sets the Azure credential to use for Key Vault and Always Encrypted.
    /// </summary>
    public SecureConnectionBuilder WithCredential(ICredentialProvider provider)
    {
        _credential = provider.GetCredential();
        _connectionFactory = new EncryptedConnectionFactory(KeyStoreProviderFactory(_credential));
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
    ///     Turns on Always Encrypted for every query, whatever the connection string says.
    /// </summary>
    /// <remarks>
    ///     Same as <c>Column Encryption Setting=Enabled</c>. Parameterized queries need an extra round trip the first time.
    /// </remarks>
    public SecureConnectionBuilder WithAlwaysEncrypted()
    {
        _enableAlwaysEncrypted = true;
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
    ///     Builds the <see cref="SqlConnection" /> with its own Always Encrypted provider.
    /// </summary>
    /// <remarks>
    ///     This method will throw an <see cref="InvalidOperationException" /> if Key Vault resolution is required.
    ///     Use <see cref="BuildAsync()" /> instead for Key Vault scenarios to avoid deadlocks.
    /// </remarks>
    public SqlConnection Build()
    {
        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Building SqlConnection.");

        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
        {
            logger.LogError("No connection string or Key Vault secret was set.");
            throw new InvalidOperationException(
                "Set a connection string (WithConnectionString) " +
                "or a Key Vault secret that holds it (WithConnectionStringFromKeyVault).");
        }

        if (_connectionString is null)
        {
            logger.LogError("Build() was called with a connection string stored in Key Vault.");
            throw new InvalidOperationException(
                "Build() cannot read the connection string from Key Vault. " +
                "Use BuildAsync(), which avoids deadlocks.");
        }

        LogDirectConnectionString(logger);
        return CreateConnection(_connectionString);
    }

    /// <summary>
    ///     Asynchronous version of <see cref="Build" /> that supports resolving secrets from Key Vault.
    /// </summary>
    public Task<SqlConnection> BuildAsync() => BuildAsync(CancellationToken.None);

    /// <inheritdoc cref="BuildAsync()" />
    public async Task<SqlConnection> BuildAsync(CancellationToken cancellationToken)
    {
        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Building SqlConnection asynchronously.");

        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
        {
            logger.LogError("No connection string or Key Vault secret was set.");
            throw new InvalidOperationException(
                "Set a connection string (WithConnectionString) " +
                "or a Key Vault secret that holds it (WithConnectionStringFromKeyVault).");
        }

        if (_connectionString is not null)
        {
            LogDirectConnectionString(logger);
            return CreateConnection(_connectionString);
        }

        var resolvedConnectionString = await ResolveConnectionStringFromKeyVaultAsync(cancellationToken);
        logger.LogInformation("Built SqlConnection with the connection string from Key Vault.");
        return CreateConnection(resolvedConnectionString);
    }

    private SqlConnection CreateConnection(string connectionString)
        => _connectionFactory!.Create(connectionString, _enableAlwaysEncrypted);

    private void LogDirectConnectionString(ILogger logger)
    {
        logger.LogInformation("Using the connection string that was set directly.");
        if (_connectionStringSecretName is not null)
            logger.LogWarning("Ignoring Key Vault secret '{SecretName}': the connection string that was set directly takes precedence.",
                _connectionStringSecretName);
    }

    private async Task<string> ResolveConnectionStringFromKeyVaultAsync(CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(_keyVaultName);
        ArgumentException.ThrowIfNullOrWhiteSpace(_connectionStringSecretName);

        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Reading connection string from Key Vault '{VaultName}' (secret: '{SecretName}').", 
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
