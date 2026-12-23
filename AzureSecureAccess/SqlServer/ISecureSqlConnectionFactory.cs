using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Creates SQL connections as configured with <c>AddSecureSqlConnection</c>. The caller disposes them.
/// </summary>
public interface ISecureSqlConnectionFactory
{
    /// <summary>
    ///     Creates a closed connection.
    /// </summary>
    Task<SqlConnection> CreateAsync(CancellationToken cancellationToken = default);

    /// <summary>
    ///     Creates and opens a connection.
    /// </summary>
    Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default);
}
