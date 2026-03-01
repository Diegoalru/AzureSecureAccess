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

    /// <summary>
    ///     Sets the Azure credential to use for Key Vault and Always Encrypted.
    /// </summary>
    public SecureConnectionBuilder WithCredential(ICredentialProvider provider)
    {
        _credential = provider.GetCredential();
        return this;
    }

    /// <summary>
    ///     Sets the SQL connection string directly.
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
        return this;
    }

    /// <summary>
    ///     Enables in-memory caching for Key Vault secret retrieval.
    /// </summary>
    public SecureConnectionBuilder WithCaching(TimeSpan? cacheDuration = null)
    {
        _enableCaching = true;
        _cacheDuration = cacheDuration;
        return this;
    }

    /// <summary>
    ///     Sets the logger factory to enable observability in the connection building process.
    /// </summary>
    public SecureConnectionBuilder WithLoggerFactory(ILoggerFactory loggerFactory)
    {
        _loggerFactory = loggerFactory;
        return this;
    }

    /// <summary>
    ///     Builds the <see cref="SqlConnection" /> registering the Always Encrypted provider.
    /// </summary>
    /// <remarks>
    ///     This method will throw an <see cref="InvalidOperationException" /> if Key Vault resolution is required.
    ///     Use <see cref="BuildAsync" /> instead for Key Vault scenarios to avoid deadlocks.
    /// </remarks>
    [Obsolete("Use BuildAsync instead when using WithConnectionStringFromKeyVault to avoid deadlocks (Sync-over-Async).")]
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

        if (_connectionStringSecretName is not null)
        {
            logger.LogError("Se intentó usar Build() con Key Vault. Lanzando excepción para evitar Sync-over-Async.");
            throw new InvalidOperationException(
                "No se puede usar Build() cuando se requiere resolución de Key Vault. " +
                "Use BuildAsync() para evitar bloqueos mutuos (deadlocks).");
        }

        AlwaysEncryptedProvider.RegisterKeyVaultProvider(_credential);

        logger.LogInformation("Utilizando connection string proporcionada directamente.");
        return new SqlConnection(_connectionString);
    }

    /// <summary>
    ///     Asynchronous version of <see cref="Build" /> that supports resolving secrets from Key Vault.
    /// </summary>
    public async Task<SqlConnection> BuildAsync()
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
            logger.LogInformation("Utilizando connection string proporcionada directamente.");
            return new SqlConnection(_connectionString);
        }

        var resolvedConnectionString = await ResolveConnectionStringFromKeyVaultAsync();
        logger.LogInformation("SqlConnection construida con éxito tras resolver secreto (asíncrono).");
        return new SqlConnection(resolvedConnectionString);
    }


    private async Task<string> ResolveConnectionStringFromKeyVaultAsync()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(_keyVaultName);
        ArgumentException.ThrowIfNullOrWhiteSpace(_connectionStringSecretName);

        var logger = _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;
        logger.LogDebug("Resolviendo connection string desde Key Vault '{VaultName}' (Secreto: '{SecretName}').", 
            _keyVaultName, _connectionStringSecretName);

        var baseLogger = _loggerFactory?.CreateLogger<KeyVaultSecretProvider>() ?? NullLogger<KeyVaultSecretProvider>.Instance;
        var baseProvider = new KeyVaultSecretProvider(_keyVaultName, _credential!, baseLogger);

        ISecretReader provider;
        if (_enableCaching)
        {
            var cachedLogger = _loggerFactory?.CreateLogger<CachedSecretProvider>() ?? NullLogger<CachedSecretProvider>.Instance;
            provider = new CachedSecretProvider(baseProvider, _cacheDuration, cachedLogger);
        }
        else
        {
            provider = baseProvider;
        }

        return await provider.GetSecretValueAsync(_connectionStringSecretName);
    }
}