using System.Data.Common;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace AzureSecureAccess.EntityFrameworkCore;

/// <summary>
///     Opens the connections of Entity Framework Core with an <see cref="ISecureSqlConnectionFactory" />.
/// </summary>
/// <remarks>
///     The connection string is only known when opening, because reading it from Key Vault is asynchronous.
/// </remarks>
internal sealed class SecureConnectionInterceptor(ISecureSqlConnectionFactory connections) : DbConnectionInterceptor
{
    public override InterceptionResult<DbConnection> ConnectionCreating(
        ConnectionCreatingEventData eventData, InterceptionResult<DbConnection> result)
        => InterceptionResult<DbConnection>.SuppressWithResult(new SqlConnection());

    public override async ValueTask<InterceptionResult> ConnectionOpeningAsync(DbConnection connection,
        ConnectionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        await connections.OpenConnectionAsync((SqlConnection)connection, cancellationToken).ConfigureAwait(false);
        return InterceptionResult.Suppress();
    }

    // For synchronous queries. It does not deadlock: the library never returns to the caller's context.
    public override InterceptionResult ConnectionOpening(
        DbConnection connection, ConnectionEventData eventData, InterceptionResult result)
    {
        connections.OpenConnectionAsync((SqlConnection)connection).GetAwaiter().GetResult();
        return InterceptionResult.Suppress();
    }
}
