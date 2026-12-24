using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace AzureSecureAccess.SqlServer;

internal sealed class SecureSqlConnectionFactory : ISecureSqlConnectionFactory
{
    private readonly SecureSqlConnectionOptions _options;
    private readonly Func<SqlColumnEncryptionKeyStoreProvider> _createKeyStore;
    private readonly EncryptedConnectionFactory _connections;

    // Null when the connection string was set directly.
    private readonly KeyVaultConnectionSource? _keyVault;

    public SecureSqlConnectionFactory(SecureSqlConnectionOptions options, ISecretReader? secretReader,
        Func<SqlColumnEncryptionKeyStoreProvider> createKeyStore, ILogger<SecureSqlConnectionFactory> logger)
    {
        _options = options;
        _createKeyStore = createKeyStore;
        _connections = new EncryptedConnectionFactory(createKeyStore());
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

    public Task<SqlConnectionDiagnosis> DiagnoseAsync(CancellationToken cancellationToken = default)
        => SqlConnectionDiagnosis.RunAsync(OpenAsync, _createKeyStore, _options.EncryptedColumns, cancellationToken);
}
