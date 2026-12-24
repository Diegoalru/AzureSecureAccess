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
    private TimeSpan _outageDuration;
    private string? _connectionString;
    private string? _connectionStringSecretName;
    private TokenCredential? _credential;
    private bool _enableCaching;
    private Uri? _vaultUri;
    private ILoggerFactory? _loggerFactory;
    private bool _enableAlwaysEncrypted;
    private EncryptedConnectionFactory? _connectionFactory;
    private string[] _trustedKeyVaults = [];
    private string[] _encryptedColumns = [];
    private readonly object _secretReaderLock = new();
    private ISecretReader? _cachedSecretReader;

    /// <summary>
    ///     Creates the reader that talks to Key Vault. Replaceable in unit tests.
    /// </summary>
    internal Func<Uri, TokenCredential, ILogger<KeyVaultSecretProvider>, ISecretReader> SecretReaderFactory { get; init; } =
        (vaultUri, credential, logger) => new KeyVaultSecretProvider(vaultUri, credential, logger);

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
        _connectionFactory = new EncryptedConnectionFactory(CreateKeyStoreProvider());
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
    /// <param name="keyVaultName">Vault name in the public Azure cloud, e.g. <c>my-keyvault</c>.</param>
    /// <param name="secretName">Name of the secret that holds the connection string.</param>
    public SecureConnectionBuilder WithConnectionStringFromKeyVault(string keyVaultName, string secretName)
        => SetKeyVaultSecret(
            string.IsNullOrWhiteSpace(keyVaultName) ? null : new Uri($"https://{keyVaultName}.vault.azure.net/"), secretName);

    /// <summary>
    ///     Same, with the full vault address, e.g. for sovereign clouds.
    /// </summary>
    /// <param name="vaultUri">Absolute https address of the vault.</param>
    /// <param name="secretName">Name of the secret that holds the connection string.</param>
    public SecureConnectionBuilder WithConnectionStringFromKeyVault(Uri vaultUri, string secretName)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        if (!vaultUri.IsAbsoluteUri || vaultUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("The vault address must be an absolute https address.", nameof(vaultUri));

        return SetKeyVaultSecret(vaultUri, secretName);
    }

    private SecureConnectionBuilder SetKeyVaultSecret(Uri? vaultUri, string secretName)
    {
        _vaultUri = vaultUri;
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
    ///     Only uses master keys of these vaults. Without calling it, any vault is accepted.
    /// </summary>
    /// <remarks>
    ///     SQL Server says where the master key is. With this list, a compromised server cannot make the application use the
    ///     key of someone else. It does not limit where the connection string is read from.
    /// </remarks>
    /// <param name="keyVaults">Names in the public Azure cloud, or https addresses.</param>
    public SecureConnectionBuilder WithTrustedKeyVaults(params string[] keyVaults)
    {
        ArgumentNullException.ThrowIfNull(keyVaults);
        if (keyVaults.Length == 0 || !keyVaults.All(TrustedKeyStoreProvider.IsValidVault))
            throw new ArgumentException("Give at least one name of a vault, or its https address.", nameof(keyVaults));

        _trustedKeyVaults = [.. keyVaults];
        if (_credential is not null)
            _connectionFactory = new EncryptedConnectionFactory(CreateKeyStoreProvider());
        return this;
    }

    /// <summary>
    ///     Says which columns must be encrypted, so <see cref="DiagnoseAsync" /> fails if the database stores one of them
    ///     without encryption.
    /// </summary>
    /// <param name="columns">Names like <c>Patients.Diagnosis</c> or <c>dbo.Patients.Diagnosis</c>.</param>
    public SecureConnectionBuilder WithEncryptedColumns(params string[] columns)
    {
        ArgumentNullException.ThrowIfNull(columns);
        if (!columns.All(ColumnKeys.IsValidColumn))
            throw new ArgumentException("Columns must have names like 'Table.Column' or 'schema.Table.Column'.", nameof(columns));

        _encryptedColumns = [.. columns];
        return this;
    }

    /// <summary>
    ///     Enables in-memory caching for Key Vault secret retrieval.
    /// </summary>
    /// <remarks>
    ///     The cache belongs to this builder: keep and reuse the same instance across
    ///     <see cref="BuildAsync" /> calls to benefit from it. Changing the credential, vault, cache
    ///     or logging configuration discards the cached value.
    /// </remarks>
    public SecureConnectionBuilder WithCaching(TimeSpan? cacheDuration = null)
    {
        return WithCaching(cacheDuration, TimeSpan.Zero);
    }

    /// <summary>
    ///     Same, and while Key Vault does not answer, keeps using an expired connection string for a limited time.
    /// </summary>
    /// <param name="cacheDuration">How long the value is used without asking. When null, 45 minutes.</param>
    /// <param name="outageDuration">
    ///     How much longer it can be used during an outage. A rotated secret may be used for this much longer.
    /// </param>
    public SecureConnectionBuilder WithCaching(TimeSpan? cacheDuration, TimeSpan outageDuration)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(outageDuration, TimeSpan.Zero);
        _enableCaching = true;
        _cacheDuration = cacheDuration;
        _outageDuration = outageDuration;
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
    ///     Use <see cref="BuildAsync" /> instead for Key Vault scenarios to avoid deadlocks.
    /// </remarks>
    public SqlConnection Build()
    {
        var logger = CreateLogger();
        logger.LogDebug("Building SqlConnection.");

        EnsureConfigured(logger);

        if (_connectionString is null)
        {
            logger.LogError("Build() was called with a connection string stored in Key Vault.");
            throw new InvalidOperationException(
                "Build() cannot read the connection string from Key Vault. " +
                "Use BuildAsync() or OpenAsync(), which avoid deadlocks.");
        }

        LogDirectConnectionString(logger);
        return CreateConnection(_connectionString);
    }

    /// <summary>
    ///     Asynchronous version of <see cref="Build" /> that supports resolving secrets from Key Vault.
    /// </summary>
    public async Task<SqlConnection> BuildAsync(CancellationToken cancellationToken = default)
    {
        var logger = CreateLogger();
        logger.LogDebug("Building SqlConnection asynchronously.");

        EnsureConfigured(logger);

        if (_connectionString is not null)
        {
            LogDirectConnectionString(logger);
            return CreateConnection(_connectionString);
        }

        var connection = await GetKeyVaultSource(logger).CreateAsync(cancellationToken).ConfigureAwait(false);
        logger.LogInformation("Built SqlConnection with the connection string from Key Vault.");
        return connection;
    }

    /// <summary>
    ///     Builds the connection and opens it.
    /// </summary>
    /// <remarks>
    ///     With <see cref="WithCaching(TimeSpan?)" />, if SQL Server rejects the login, the connection string is read from Key Vault
    ///     again. When it changed, e.g. after rotating the password, the connection is tried once more.
    /// </remarks>
    public async Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default)
    {
        var logger = CreateLogger();
        EnsureConfigured(logger);

        if (_connectionString is not null)
        {
            LogDirectConnectionString(logger);
            return await CreateConnection(_connectionString)
                .OpenOrDisposeAsync(connection => connection.OpenAsync(cancellationToken)).ConfigureAwait(false);
        }

        var source = GetKeyVaultSource(logger);
        return await new SqlConnection()
            .OpenOrDisposeAsync(connection => source.OpenAsync(connection, cancellationToken)).ConfigureAwait(false);
    }

    /// <inheritdoc cref="ISecureSqlConnectionFactory.DiagnoseAsync" />
    public Task<SqlConnectionDiagnosis> DiagnoseAsync(CancellationToken cancellationToken = default)
    {
        EnsureConfigured(CreateLogger());
        return SqlConnectionDiagnosis.RunAsync(OpenAsync, CreateKeyStoreProvider, _encryptedColumns, cancellationToken);
    }

    private SqlColumnEncryptionKeyStoreProvider CreateKeyStoreProvider()
        => TrustedKeyStoreProvider.Wrap(KeyStoreProviderFactory(_credential!), _trustedKeyVaults);

    private ILogger<SecureConnectionBuilder> CreateLogger()
        => _loggerFactory?.CreateLogger<SecureConnectionBuilder>() ?? NullLogger<SecureConnectionBuilder>.Instance;

    private void EnsureConfigured(ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
        {
            logger.LogError("No connection string or Key Vault secret was set.");
            throw new InvalidOperationException(
                "Set a connection string (WithConnectionString) " +
                "or a Key Vault secret that holds it (WithConnectionStringFromKeyVault).");
        }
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

    private KeyVaultConnectionSource GetKeyVaultSource(ILogger logger)
    {
        if (_vaultUri is null)
            throw new ArgumentException("The Key Vault name is empty.");
        ArgumentException.ThrowIfNullOrWhiteSpace(_connectionStringSecretName);

        logger.LogDebug("Reading connection string from '{VaultUri}' (secret: '{SecretName}').", _vaultUri, _connectionStringSecretName);
        return new KeyVaultConnectionSource(GetSecretReader(_vaultUri, _credential!), _connectionStringSecretName,
            _connectionFactory!, _enableAlwaysEncrypted, logger);
    }

    private ISecretReader GetSecretReader(Uri vaultUri, TokenCredential credential)
    {
        if (!_enableCaching)
            return CreateSecretReader(vaultUri, credential);

        lock (_secretReaderLock)
        {
            return _cachedSecretReader ??= new CachedSecretProvider(
                CreateSecretReader(vaultUri, credential),
                _cacheDuration,
                _loggerFactory?.CreateLogger<CachedSecretProvider>() ?? NullLogger<CachedSecretProvider>.Instance)
            {
                OutageDuration = _outageDuration
            };
        }
    }

    private ISecretReader CreateSecretReader(Uri vaultUri, TokenCredential credential)
    {
        var logger = _loggerFactory?.CreateLogger<KeyVaultSecretProvider>() ?? NullLogger<KeyVaultSecretProvider>.Instance;
        return SecretReaderFactory(vaultUri, credential, logger);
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
