using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.SqlServer;

internal static class SqlConnectionExtensions
{
    internal static async Task<SqlConnection> OpenOrDisposeAsync(this SqlConnection connection, CancellationToken cancellationToken)
    {
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
