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
    /// <remarks>
    ///     If SQL Server rejects the login and the connection string was cached, it is read from Key Vault again. When it
    ///     changed, e.g. after rotating the password, the connection is tried once more.
    /// </remarks>
    Task<SqlConnection> OpenAsync(CancellationToken cancellationToken = default);
}
