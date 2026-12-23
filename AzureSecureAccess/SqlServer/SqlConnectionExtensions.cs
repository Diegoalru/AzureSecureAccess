using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.SqlServer;

internal static class SqlConnectionExtensions
{
    /// <summary>
    ///     Opens the connection and returns it, or disposes it if it cannot be opened.
    /// </summary>
    internal static async Task<SqlConnection> OpenOrDisposeAsync(this SqlConnection connection, Func<SqlConnection, Task> open)
    {
        try
        {
            await open(connection).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
