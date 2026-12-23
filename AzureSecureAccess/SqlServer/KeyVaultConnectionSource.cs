using AzureSecureAccess.Observability;
using AzureSecureAccess.Secrets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Connections whose connection string is a Key Vault secret.
/// </summary>
internal sealed class KeyVaultConnectionSource(
    ISecretReader secretReader,
    string secretName,
    EncryptedConnectionFactory connections,
    bool enableAlwaysEncrypted,
    ILogger logger)
{
    private const int LoginFailed = 18456;

    internal async Task<SqlConnection> CreateAsync(CancellationToken cancellationToken)
    {
        var connection = new SqlConnection();
        Configure(connection, await secretReader.GetSecretValueAsync(secretName, cancellationToken).ConfigureAwait(false));
        return connection;
    }

    internal async Task OpenAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        var connectionString = await secretReader.GetSecretValueAsync(secretName, cancellationToken).ConfigureAwait(false);
        Configure(connection, connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (SqlException ex) when (ex.Number == LoginFailed)
        {
            // The password may have been rotated while the old connection string was cached. Trying again with the same
            // one is pointless and could lock the account.
            var current = await TryRefreshAsync(connectionString, cancellationToken).ConfigureAwait(false);
            if (current is null || current == connectionString)
                throw;

            logger.LogWarning("SQL Server rejected the cached login. Trying again with the current value of secret '{SecretName}'.",
                secretName);
            Configure(connection, current);
            var succeeded = false;
            try
            {
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
                succeeded = true;
            }
            finally
            {
                Metrics.RecordLoginRetry(succeeded);
            }
        }
    }

    private void Configure(SqlConnection connection, string connectionString)
    {
        try
        {
            connections.Configure(connection, connectionString, enableAlwaysEncrypted);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            // Without the original exception: its message can quote part of the secret.
            throw new InvalidOperationException($"Secret '{secretName}' does not hold a valid SQL Server connection string.");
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
            return await cache.RefreshAsync(secretName, rejected, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Could not read secret '{SecretName}' again after SQL Server rejected the login.", secretName);
            return null;
        }
    }
}
