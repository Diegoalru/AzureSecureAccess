using System.Collections.Concurrent;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AzureSecureAccess.HealthChecks;

/// <summary>
///     Says which secrets and certificates expire soon.
/// </summary>
internal sealed class KeyVaultExpirationHealthCheck(
    KeyVaultExpirationOptions options,
    Func<string, CancellationToken, Task<DateTimeOffset?>> readSecret,
    Func<string, CancellationToken, Task<DateTimeOffset?>> readCertificate,
    TimeProvider clock) : IHealthCheck
{
    // Applications are probed every few seconds, but the dates hardly ever change.
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, Expiration> _expirations = new();

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var items = await Task.WhenAll(
            options.SecretNames.Select(name => ReadAsync($"secret '{name}'", name, readSecret, cancellationToken))
                .Concat(options.CertificateNames.Select(name =>
                    ReadAsync($"certificate '{name}'", name, readCertificate, cancellationToken)))).ConfigureAwait(false);

        var now = clock.GetUtcNow();
        var status = HealthStatus.Healthy;
        var problems = new List<string>();
        foreach (var item in items)
        {
            if (item.Error is not null)
                Add(context.Registration.FailureStatus, $"Could not read {item.Label}.");
            else if (item.ExpiresOn <= now)
                Add(context.Registration.FailureStatus, $"The {item.Label} expired on {item.ExpiresOn:yyyy-MM-dd}.");
            else if (item.ExpiresOn <= now + options.WarningPeriod)
                Add(HealthStatus.Degraded, $"The {item.Label} expires on {item.ExpiresOn:yyyy-MM-dd}.");
        }

        var errors = items.Select(item => item.Error).OfType<Exception>().ToArray();
        return new HealthCheckResult(status, problems.Count == 0 ? null : string.Join(" ", problems),
            errors.Length > 1 ? new AggregateException(errors) : errors.FirstOrDefault());

        void Add(HealthStatus itemStatus, string problem)
        {
            // The worst one has the lowest value.
            status = itemStatus < status ? itemStatus : status;
            problems.Add(problem);
        }
    }

    private async Task<Item> ReadAsync(string label, string name, Func<string, CancellationToken, Task<DateTimeOffset?>> read,
        CancellationToken cancellationToken)
    {
        if (_expirations.TryGetValue(label, out var known) && clock.GetElapsedTime(known.ReadAt) < RefreshInterval)
            return new Item(label, known.ExpiresOn, null);

        try
        {
            var expiresOn = await read(name, cancellationToken).ConfigureAwait(false);
            _expirations[label] = new Expiration(expiresOn, clock.GetTimestamp());
            return new Item(label, expiresOn, null);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            return new Item(label, null, ex);
        }
    }

    private sealed record Expiration(DateTimeOffset? ExpiresOn, long ReadAt);

    private sealed record Item(string Label, DateTimeOffset? ExpiresOn, Exception? Error);
}
