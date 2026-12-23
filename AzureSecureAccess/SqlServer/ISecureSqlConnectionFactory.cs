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

    /// <summary>
    ///     Opens a closed connection that other code created, e.g. an ORM, with this connection string and keys.
    /// </summary>
    /// <remarks>
    ///     Same as <see cref="OpenAsync" />, but the connection still belongs to the caller. Its connection string is replaced.
    /// </remarks>
    Task OpenConnectionAsync(SqlConnection connection, CancellationToken cancellationToken = default)
        => throw new NotSupportedException();

    /// <summary>
    ///     Checks everything an encrypted query needs and says what is missing: the connection, the permissions in the
    ///     database and the access to the keys.
    /// </summary>
    Task<SqlConnectionDiagnosis> DiagnoseAsync(CancellationToken cancellationToken = default)
        => throw new NotSupportedException();
}
