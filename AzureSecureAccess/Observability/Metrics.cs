using System.Diagnostics;
using System.Diagnostics.Metrics;
using Azure;

namespace AzureSecureAccess.Observability;

/// <summary>
///     What the official packages do not measure. No tag holds the name of a secret, a server or a user.
/// </summary>
internal static class Metrics
{
    internal const string MeterName = "AzureSecureAccess";

    private static readonly Meter Meter = new(MeterName);

    private static readonly Counter<long> CacheReads = Meter.CreateCounter<long>(
        "azure_secure_access.secret_cache.reads", "{read}", "Secrets asked to the cache, by result: hit, miss, or stale when Key Vault did not answer.");

    private static readonly Counter<long> LoginRetries = Meter.CreateCounter<long>(
        "azure_secure_access.sql.login_retries", "{retry}",
        "Logins tried again because the connection string changed in Key Vault, by result: success or failure.");

    private static readonly Histogram<double> KeyVaultDuration = Meter.CreateHistogram(
        "azure_secure_access.key_vault.duration", "s", "Time to complete a Key Vault operation, including its retries.",
        advice: new InstrumentAdvice<double>
        {
            HistogramBucketBoundaries = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30]
        });

    internal static void RecordCacheRead(string result)
        => CacheReads.Add(1, new KeyValuePair<string, object?>("result", result));

    internal static void RecordLoginRetry(bool succeeded)
        => LoginRetries.Add(1, new KeyValuePair<string, object?>("result", succeeded ? "success" : "failure"));

    internal static async Task<T> MeasureKeyVaultAsync<T>(string kind, string operation, Func<ValueTask<T>> action)
    {
        var start = Stopwatch.GetTimestamp();
        var tags = new TagList { { "kind", kind }, { "operation", operation } };
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            tags.Add("error.type", GetErrorType(ex));
            throw;
        }
        finally
        {
            KeyVaultDuration.Record(Stopwatch.GetElapsedTime(start).TotalSeconds, tags);
        }
    }

    private static string GetErrorType(Exception exception) => exception switch
    {
        RequestFailedException { Status: > 0 } ex => ex.Status.ToString(),
        OperationCanceledException => "canceled",
        _ => exception.GetType().FullName!
    };
}
