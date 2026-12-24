using System.Diagnostics;
using AzureSecureAccess.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     A connection registered in the container. Its name is empty for the one without a key.
/// </summary>
internal sealed record SecureSqlRegistration(string Name);

/// <summary>
///     Prepares the connections that ask for it before the application takes requests. It never stops it from starting.
/// </summary>
internal sealed class SecureSqlWarmUpService(IServiceProvider services, IEnumerable<SecureSqlRegistration> registrations) : IHostedService
{
    private readonly ILogger _logger = services.GetService<ILogger<SecureSqlWarmUpService>>() ?? NullLogger<SecureSqlWarmUpService>.Instance;

    /// <summary>
    ///     Replaceable in tests.
    /// </summary>
    internal TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var options = services.GetRequiredService<IOptionsMonitor<SecureSqlConnectionOptions>>();
        return Task.WhenAll(registrations.Select(r => r.Name).Distinct()
            .Where(name => options.Get(name).WarmUpOnStart)
            .Select(name => WarmUpAsync(name, cancellationToken)));
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task WarmUpAsync(string name, CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        var label = name.Length == 0 ? "default" : name;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Timeout);
        try
        {
            // The first token request may block instead of waiting, and not every step can be canceled.
            await Task.Run(() => PrepareAsync(name, limit.Token), limit.Token).WaitAsync(limit.Token).ConfigureAwait(false);
            _logger.LogInformation("Connection '{Connection}' is ready after {Seconds:F1} s.", label,
                Stopwatch.GetElapsedTime(start).TotalSeconds);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Could not prepare connection '{Connection}' in {Seconds:F1} s. The application starts anyway.",
                label, Stopwatch.GetElapsedTime(start).TotalSeconds);
        }
    }

    private async Task PrepareAsync(string name, CancellationToken cancellationToken)
    {
        var connections = name.Length == 0
            ? services.GetRequiredService<ISecureSqlConnectionFactory>()
            : services.GetRequiredKeyedService<ISecureSqlConnectionFactory>(name);
        // Closing it returns it to the pool, ready for the first request.
        var connection = await connections.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var _ = connection.ConfigureAwait(false);
        if (connections is SecureSqlConnectionFactory own)
            await own.UnwrapKeysAsync(connection, cancellationToken).ConfigureAwait(false);
    }
}
