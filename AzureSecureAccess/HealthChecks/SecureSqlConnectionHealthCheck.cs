using AzureSecureAccess.SqlServer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AzureSecureAccess.HealthChecks;

/// <summary>
///     Opens the connection and runs a query. It takes the connection string from the cache, as the application does.
/// </summary>
internal sealed class SecureSqlConnectionHealthCheck(IServiceProvider services, string? connectionName) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            var connections = connectionName is null
                ? services.GetRequiredService<ISecureSqlConnectionFactory>()
                : services.GetRequiredKeyedService<ISecureSqlConnectionFactory>(connectionName);
            var connection = await connections.OpenAsync(cancellationToken).ConfigureAwait(false);
            await using var _ = connection.ConfigureAwait(false);
            // A pooled connection opens without talking to the server.
            var command = connection.CreateCommand();
            await using var __ = command.ConfigureAwait(false);
            command.CommandText = "SELECT 1;";
            await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy();
        }
        catch (Exception ex)
        {
            // SqlClient does not always report a cancellation as such.
            cancellationToken.ThrowIfCancellationRequested();
            // Applications often return the description, and the message can name the server and the user.
            return new HealthCheckResult(context.Registration.FailureStatus, "The database cannot be used. The log has the details.", ex);
        }
    }
}
