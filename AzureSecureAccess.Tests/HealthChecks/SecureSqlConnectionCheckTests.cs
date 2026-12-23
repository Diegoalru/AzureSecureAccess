using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AzureSecureAccess.Tests.HealthChecks;

public class SecureSqlConnectionCheckTests
{
    [Fact]
    public async Task Timeout_IsShorterThanTheOneOfTheConnection()
    {
        // Nothing listens there, and SqlClient keeps trying until its own timeout.
        var services = new ServiceCollection().AddLogging()
            .AddSecureSqlConnection(o => o.ConnectionString = "Server=127.0.0.1,1;User ID=a;Password=b;Connect Timeout=30");
        services.AddHealthChecks().AddSecureSqlConnectionCheck(timeout: TimeSpan.FromSeconds(1));
        await using var provider = services.BuildServiceProvider();
        var start = Stopwatch.GetTimestamp();

        var report = await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync();

        Assert.Equal(HealthStatus.Unhealthy, report.Status);
        Assert.InRange(Stopwatch.GetElapsedTime(start), TimeSpan.Zero, TimeSpan.FromSeconds(15));
    }
}
