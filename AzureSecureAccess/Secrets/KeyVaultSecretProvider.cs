using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Observability;
using AzureSecureAccess.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Polly;

namespace AzureSecureAccess.Secrets;

/// <summary>
///     Reads and writes Azure Key Vault secrets. Values are never logged.
/// </summary>
public class KeyVaultSecretProvider : ISecretManager
{
    private readonly SecretClient _secretClient;
    private readonly ResiliencePipeline _resiliencePipeline;
    private readonly ILogger<KeyVaultSecretProvider> _logger;

    /// <summary>
    ///     Uses your own client. Without a pipeline, retries are governed by the client's <c>Retry</c> options.
    /// </summary>
    /// <remarks>
    ///     When passing a pipeline, set <c>Retry.MaxRetries = 0</c> on the client; otherwise the attempts of both layers
    ///     multiply.
    /// </remarks>
    public KeyVaultSecretProvider(SecretClient secretClient, ResiliencePipeline? resiliencePipeline = null,
        ILogger<KeyVaultSecretProvider>? logger = null)
    {
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
        _resiliencePipeline = resiliencePipeline ?? ResiliencePipeline.Empty;
        _logger = logger ?? NullLogger<KeyVaultSecretProvider>.Instance;
    }

    /// <summary>
    ///     Uses a vault of the public Azure cloud, by name.
    /// </summary>
    public KeyVaultSecretProvider(string keyVaultName, TokenCredential credential, ILogger<KeyVaultSecretProvider>? logger = null)
        : this(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential, logger)
    {
    }

    /// <summary>
    ///     Uses the full vault address, e.g. for sovereign clouds.
    /// </summary>
    public KeyVaultSecretProvider(Uri vaultUri, TokenCredential credential, ILogger<KeyVaultSecretProvider>? logger = null)
        : this(new SecretClient(vaultUri, credential, ResiliencePipelineProvider.WithoutSdkRetries(new SecretClientOptions())),
               ResiliencePipelineProvider.GetKeyVaultPipeline(),
               logger)
    {
    }

    internal Uri? VaultUri => _secretClient.VaultUri;

    #region Secret Operations

    /// <inheritdoc />
    public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default)
        => ExecuteAsync("read", secretName, null, async ct =>
        {
            var secret = await _secretClient.GetSecretAsync(secretName, null, ct).ConfigureAwait(false);
            return secret.Value.Value;
        }, cancellationToken);

    /// <inheritdoc />
    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default)
        => ExecuteAsync("read", secretName, secretVersion, async ct =>
        {
            var secret = await _secretClient.GetSecretAsync(secretName, secretVersion, ct).ConfigureAwait(false);
            return secret.Value.Value;
        }, cancellationToken);

    /// <inheritdoc />
    public Task SetSecretValueAsync(string secretName, string secretValue, CancellationToken cancellationToken = default)
        => ExecuteAsync("set", secretName, null, async ct =>
        {
            await _secretClient.SetSecretAsync(secretName, secretValue, ct).ConfigureAwait(false);
            return true;
        }, cancellationToken);

    /// <summary>
    ///     Starts deleting a secret. It does not wait for Key Vault to finish the operation.
    /// </summary>
    public Task DeleteSecretAsync(string secretName, CancellationToken cancellationToken = default)
        => ExecuteAsync("delete", secretName, null, async ct =>
        {
            await _secretClient.StartDeleteSecretAsync(secretName, ct).ConfigureAwait(false);
            return true;
        }, cancellationToken, LogLevel.Warning);

    /// <inheritdoc />
    public Task PurgeSecretAsync(string secretName, CancellationToken cancellationToken = default)
        => ExecuteAsync("purge", secretName, null, async ct =>
        {
            await _secretClient.PurgeDeletedSecretAsync(secretName, ct).ConfigureAwait(false);
            return true;
        }, cancellationToken, LogLevel.Warning);

    /// <summary>
    ///     Null when the secret never expires. Key Vault gives the date with the value, which is dropped here.
    /// </summary>
    internal Task<DateTimeOffset?> GetExpirationAsync(string secretName, CancellationToken cancellationToken)
        => ExecuteAsync("read", secretName, null, async ct =>
        {
            var secret = await _secretClient.GetSecretAsync(secretName, null, ct).ConfigureAwait(false);
            return secret.Value.Properties.ExpiresOn;
        }, cancellationToken);

    #endregion

    /// <summary>
    ///     Runs a Key Vault call through the resilience pipeline with uniform logging and error mapping.
    ///     Cancellation requested by the caller is propagated untouched.
    /// </summary>
    private async Task<T> ExecuteAsync<T>(string operation, string secretName, string? secretVersion,
        Func<CancellationToken, ValueTask<T>> action, CancellationToken cancellationToken,
        LogLevel startLevel = LogLevel.Debug)
    {
        var versionLabel = secretVersion ?? "latest";
        _logger.Log(startLevel, "Starting '{Operation}' on secret '{SecretName}' (version: {SecretVersion}) in '{VaultUri}'.",
            operation, secretName, versionLabel, _secretClient.VaultUri);
        try
        {
            var result = await Metrics.MeasureKeyVaultAsync("secret", operation,
                () => _resiliencePipeline.ExecuteAsync(action, cancellationToken)).ConfigureAwait(false);
            _logger.LogInformation("Completed '{Operation}' on secret '{SecretName}' (version: {SecretVersion}) in '{VaultUri}'.",
                operation, secretName, versionLabel, _secretClient.VaultUri);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RequestFailedException ex)
        {
            _logger.LogError(ex,
                "Key Vault failed to {Operation} secret '{SecretName}' (version: {SecretVersion}) in '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.",
                operation, secretName, versionLabel, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", GetRequestId(ex));
            throw ResiliencePipelineProvider.MapSecretException(ex, secretName);
        }
        catch (AuthenticationFailedException ex)
        {
            _logger.LogError(ex, "Could not authenticate to Azure to {Operation} secret '{SecretName}' in '{VaultUri}'.",
                operation, secretName, _secretClient.VaultUri);
            throw new KeyVaultAuthenticationException(
                $"Could not authenticate to Azure to {operation} secret '{secretName}'.", ex);
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Unexpected error trying to {Operation} secret '{SecretName}' (version: {SecretVersion}) in '{VaultUri}'.",
                operation, secretName, versionLabel, _secretClient.VaultUri);
            throw new InvalidOperationException(secretVersion is null
                ? $"Unexpected error trying to {operation} secret '{secretName}'."
                : $"Unexpected error trying to {operation} version '{secretVersion}' of secret '{secretName}'.", ex);
        }
    }

    private static string GetRequestId(RequestFailedException ex)
    {
        var requestId = ex.Data["RequestId"]?.ToString();
        if (string.IsNullOrEmpty(requestId))
            ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);

        return requestId ?? "N/A";
    }
}
