using System;
using Azure;
using AzureSecureAccess.Exceptions;
using Polly;
using Polly.Retry;

namespace AzureSecureAccess.Resilience;

/// <summary>
///     Provides resilience pipelines for Azure operations.
/// </summary>
public static class ResiliencePipelineProvider
{
    /// <summary>
    ///     Returns a resilience pipeline for Key Vault operations.
    /// </summary>
    public static ResiliencePipeline GetKeyVaultPipeline()
    {
        return new ResiliencePipelineBuilder()
            .AddRetry(new RetryStrategyOptions
            {
                ShouldHandle = new PredicateBuilder()
                    .Handle<RequestFailedException>(ex => IsTransient(ex))
                    .Handle<Exception>(ex => ex is TimeoutException),
                MaxRetryAttempts = 3,
                Delay = TimeSpan.FromSeconds(2),
                BackoffType = DelayBackoffType.Exponential,
                UseJitter = true
            })
            .Build();
    }

    /// <summary>
    ///     Determines if an Azure RequestFailedException is transient.
    /// </summary>
    public static bool IsTransient(RequestFailedException ex)
    {
        // 408: Request Timeout
        // 429: Too Many Requests (Throttling)
        // 500: Internal Server Error
        // 502: Bad Gateway
        // 503: Service Unavailable
        // 504: Gateway Timeout
        return ex.Status is 408 or 429 or >= 500;
    }

    /// <summary>
    ///     Maps a RequestFailedException to a domain-specific KeyVaultException.
    /// </summary>
    public static Exception MapException(RequestFailedException ex, string resourceName, string resourceType)
    {
        return ex.Status switch
        {
            404 => resourceType.Equals("certificado", StringComparison.OrdinalIgnoreCase)
                ? new KeyVaultCertificateNotFoundException(resourceName, ex)
                : new KeyVaultSecretNotFoundException(resourceName, ex),
            403 => new KeyVaultAccessDeniedException($"Acceso denegado al intentar acceder al {resourceType} '{resourceName}'.", ex),
            _ => new KeyVaultOperationException($"Error al realizar operación sobre el {resourceType} '{resourceName}'.", ex)
        };
    }
}
