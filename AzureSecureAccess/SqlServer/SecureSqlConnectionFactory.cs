using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace AzureSecureAccess.SqlServer;

internal sealed class SecureSqlConnectionFactory(
    SecureSqlConnectionOptions options,
    ISecretReader? secretReader,
    EncryptedConnectionFactory connections,
    ILogger<SecureSqlConnectionFactory> logger) : ISecureSqlConnectionFactory
{
    // Null when the connection string was set directly.
    private readonly KeyVaultConnectionSource? _keyVault = string.IsNullOrWhiteSpace(options.ConnectionString)
        ? new KeyVaultConnectionSource(
            secretReader!, options.ConnectionStringSecretName!, connections, options.EnableAlwaysEncrypted, logger)
        : null;

    public Task<SqlConnection> CreateAsync(CancellationToken cancellationToken = default)
        => _keyVault?.CreateAsync(cancellationToken) ?? Task.FromResult(CreateDirect());

    public Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default)
        => _keyVault?.OpenAsync(cancellationToken) ?? CreateDirect().OpenOrDisposeAsync(cancellationToken);

    private SqlConnection CreateDirect() => connections.Create(options.ConnectionString!, options.EnableAlwaysEncrypted);
}
