using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace AzureSecureAccess.SqlServer;

internal sealed class SecureSqlConnectionFactory : ISecureSqlConnectionFactory
{
    private readonly SecureSqlConnectionOptions _options;
    private readonly Func<SqlColumnEncryptionKeyStoreProvider> _createKeyStore;
    private readonly SqlColumnEncryptionKeyStoreProvider _keyStore;
    private readonly EncryptedConnectionFactory _connections;

    // Null when the connection string was set directly.
    private readonly KeyVaultConnectionSource? _keyVault;

    public SecureSqlConnectionFactory(SecureSqlConnectionOptions options, ISecretReader? secretReader,
        Func<SqlColumnEncryptionKeyStoreProvider> createKeyStore, ILogger<SecureSqlConnectionFactory> logger)
    {
        _options = options;
        _createKeyStore = createKeyStore;
        _connections = new EncryptedConnectionFactory(_keyStore = createKeyStore());
        if (string.IsNullOrWhiteSpace(options.ConnectionString))
            _keyVault = new KeyVaultConnectionSource(
                secretReader!, options.ConnectionStringSecretName!, _connections, options.EnableAlwaysEncrypted, logger);
    }

    public Task<SqlConnection> CreateAsync(CancellationToken cancellationToken = default)
        => _keyVault?.CreateAsync(cancellationToken)
           ?? Task.FromResult(_connections.Create(_options.ConnectionString!, _options.EnableAlwaysEncrypted));

    public Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default)
        => new SqlConnection().OpenOrDisposeAsync(connection => OpenConnectionAsync(connection, cancellationToken));

    public Task OpenConnectionAsync(SqlConnection connection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (_keyVault is not null)
            return _keyVault.OpenAsync(connection, cancellationToken);

        _connections.Configure(connection, _options.ConnectionString!, _options.EnableAlwaysEncrypted);
        return connection.OpenAsync(cancellationToken);
    }

    /// <summary>
    ///     Leaves the column keys in the cache of the key store that the connections use.
    /// </summary>
    internal async Task UnwrapKeysAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        if (new SqlConnectionStringBuilder(connection.ConnectionString).ColumnEncryptionSetting != SqlConnectionColumnEncryptionSetting.Enabled)
            return;

        foreach (var key in (await ColumnKeys.ReadAsync(connection, cancellationToken).ConfigureAwait(false)).Where(k => k.IsInKeyVault))
            // Not cleared: the cache may return the same array to the connections.
            await key.UnwrapAsync(_keyStore, cancellationToken).ConfigureAwait(false);
    }

    public Task<SqlConnectionDiagnosis> DiagnoseAsync(CancellationToken cancellationToken = default)
        => SqlConnectionDiagnosis.RunAsync(OpenAsync, _createKeyStore, _options.EncryptedColumns, cancellationToken);
}
