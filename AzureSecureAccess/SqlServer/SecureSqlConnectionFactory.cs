using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.SqlServer;

internal sealed class SecureSqlConnectionFactory(
    SecureSqlConnectionOptions options,
    ISecretReader? secretReader,
    EncryptedConnectionFactory connections) : ISecureSqlConnectionFactory
{
    public async Task<SqlConnection> CreateAsync(CancellationToken cancellationToken = default)
    {
        var connectionString = options.ConnectionString
            ?? await secretReader!.ReadAsync(options.ConnectionStringSecretName!, null, cancellationToken);
        return connections.Create(connectionString, options.EnableAlwaysEncrypted);
    }

    public async Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default)
    {
        var connection = await CreateAsync(cancellationToken);
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }
}
