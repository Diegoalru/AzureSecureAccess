using System;
using System.Globalization;
using Azure;
using Azure.Core;
using AzureSecureAccess.Exceptions;
using Polly;
using Polly.Retry;

namespace AzureSecureAccess.Resilience;

/// <summary>
///     Provides resilience pipelines for Azure operations.
/// </summary>
public static class ResiliencePipelineProvider
{
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromMinutes(1);

    /// <summary>
    ///     Returns a resilience pipeline for Key Vault operations.
    /// </summary>
    /// <remarks>
    ///     Azure SDK clients retry on their own. When combining this pipeline with your own client, set
    ///     <c>ClientOptions.Retry.MaxRetries = 0</c> on it; otherwise the attempts of both layers multiply.
    /// </remarks>
    public static ResiliencePipeline GetKeyVaultPipeline() => GetKeyVaultPipeline(TimeSpan.FromSeconds(2));

    internal static ResiliencePipeline GetKeyVaultPipeline(TimeSpan baseDelay)
    {
        return new ResiliencePipelineBuilder()
            .AddRetry(new RetryStrategyOptions
            {
                ShouldHandle = args => ValueTask.FromResult(args.Outcome.Exception switch
                {
                    RequestFailedException ex => IsTransient(ex),
                    TimeoutException => true,
                    // The SDK reports its own network timeout as a cancellation nobody asked for.
                    OperationCanceledException => !args.Context.CancellationToken.IsCancellationRequested,
                    _ => false
                }),
                MaxRetryAttempts = 3,
                Delay = baseDelay,
                BackoffType = DelayBackoffType.Exponential,
                UseJitter = true,
                // null falls back to the exponential delay above.
                DelayGenerator = args => ValueTask.FromResult(GetRetryAfter(args.Outcome.Exception))
            })
            .Build();
    }

    /// <summary>
    ///     Turns off the SDK's own retries for clients created by this library, leaving Polly as the only layer.
    /// </summary>
    internal static TOptions WithoutSdkRetries<TOptions>(TOptions options) where TOptions : ClientOptions
    {
        options.Retry.MaxRetries = 0;
        return options;
    }

    private static TimeSpan? GetRetryAfter(Exception? exception)
    {
        if (exception is not RequestFailedException ex ||
            ex.GetRawResponse()?.Headers.TryGetValue("Retry-After", out var value) is not true ||
            !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ||
            seconds == 0)
            return null;

        var delay = TimeSpan.FromSeconds(seconds);
        return delay < MaxRetryAfter ? delay : MaxRetryAfter;
    }

    /// <summary>
    ///     Determines if an Azure RequestFailedException is transient.
    /// </summary>
    public static bool IsTransient(RequestFailedException ex)
    {
        // 0: No response (connection, DNS or TLS failure)
        // 408: Request Timeout
        // 429: Too Many Requests (Throttling)
        // 500: Internal Server Error
        // 502: Bad Gateway
        // 503: Service Unavailable
        // 504: Gateway Timeout
        return ex.Status is 0 or 408 or 429 or >= 500;
    }

    internal static KeyVaultException MapSecretException(RequestFailedException ex, string secretName)
        => ex.Status == 404 ? new KeyVaultSecretNotFoundException(secretName, ex) : MapException(ex, $"secret '{secretName}'");

    internal static KeyVaultException MapCertificateException(RequestFailedException ex, string certificateName)
        => ex.Status == 404
            ? new KeyVaultCertificateNotFoundException(certificateName, ex)
            : MapException(ex, $"certificate '{certificateName}'");

    private static KeyVaultException MapException(RequestFailedException ex, string resource)
        => ex.Status == 403
            ? new KeyVaultAccessDeniedException($"Access to {resource} was denied.", ex)
            : new KeyVaultOperationException($"Key Vault operation on {resource} failed.", ex);
}
