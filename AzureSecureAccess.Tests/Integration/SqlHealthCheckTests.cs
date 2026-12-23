using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class SqlHealthCheckTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    [Fact]
    public async Task EachConnection_HasItsOwnStatus()
    {
        var services = new ServiceCollection().AddLogging()
            .AddSecureSqlConnection(o => o.ConnectionString = CreateConnectionString())
            .AddSecureSqlConnection("wrong", o => o.ConnectionString = CreateConnectionString("private-database"))
            .AddSecureDbContext<EmptyContext>(o => o.ConnectionString = CreateConnectionString());
        services.AddHealthChecks()
            .AddSecureSqlConnectionCheck()
            .AddSecureSqlConnectionCheck("wrong")
            .AddSecureSqlConnectionCheck("not-registered", failureStatus: HealthStatus.Degraded)
            .AddSecureDbContextCheck<EmptyContext>();
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        var entries = (await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync()).Entries;

        Assert.Equal(HealthStatus.Healthy, entries["sql-server"].Status);
        Assert.Equal(HealthStatus.Healthy, entries[nameof(EmptyContext)].Status);
        Assert.Equal(HealthStatus.Unhealthy, entries["wrong"].Status);
        Assert.Equal(HealthStatus.Degraded, entries["not-registered"].Status);
        // The details go to the log, not to whoever calls the health endpoint.
        Assert.Contains("private-database", Assert.IsType<SqlException>(entries["wrong"].Exception).Message);
        Assert.DoesNotContain("private-database", entries["wrong"].Description);
    }

    private string CreateConnectionString(string database = "master")
        => new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            InitialCatalog = database,
            TrustServerCertificate = true
        }.ConnectionString;

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options) : DbContext(options);
}
