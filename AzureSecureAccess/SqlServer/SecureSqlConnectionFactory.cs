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
    private const int LoginFailed = 18456;

    public async Task<SqlConnection> CreateAsync(CancellationToken cancellationToken = default)
        => Create(await GetConnectionStringAsync(cancellationToken));

    public async Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default)
    {
        var connectionString = await GetConnectionStringAsync(cancellationToken);
        try
        {
            return await OpenAsync(connectionString, cancellationToken);
        }
        catch (SqlException ex) when (ex.Number == LoginFailed && options.ConnectionString is null)
        {
            // The password may have been rotated while the old connection string was cached. Trying again with the same
            // one is pointless and could lock the account.
            var current = await TryRefreshAsync(connectionString, cancellationToken);
            if (current is null || current == connectionString)
                throw;

            logger.LogWarning("SQL Server rejected the cached login. Trying again with the current value of secret '{SecretName}'.",
                options.ConnectionStringSecretName);
            return await OpenAsync(current, cancellationToken);
        }
    }

    private async Task<string> GetConnectionStringAsync(CancellationToken cancellationToken)
        => options.ConnectionString
           ?? await secretReader!.GetSecretValueAsync(options.ConnectionStringSecretName!, cancellationToken);

    private SqlConnection Create(string connectionString) => connections.Create(connectionString, options.EnableAlwaysEncrypted);

    private async Task<SqlConnection> OpenAsync(string connectionString, CancellationToken cancellationToken)
    {
        var connection = Create(connectionString);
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

    /// <summary>
    ///     Returns null when there is no cache to refresh or Key Vault fails, so the caller reports the login error.
    /// </summary>
    private async Task<string?> TryRefreshAsync(string rejected, CancellationToken cancellationToken)
    {
        if (secretReader is not CachedSecretProvider cache)
            return null;

        try
        {
            return await cache.RefreshAsync(options.ConnectionStringSecretName!, rejected, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Could not read secret '{SecretName}' again after SQL Server rejected the login.",
                options.ConnectionStringSecretName);
            return null;
        }
    }
}
