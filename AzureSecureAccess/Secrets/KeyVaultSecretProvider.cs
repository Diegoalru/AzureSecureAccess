using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Polly;

namespace AzureSecureAccess.Secrets;

public class KeyVaultSecretProvider : ISecretManager
{
    private readonly SecretClient _secretClient;
    private readonly ResiliencePipeline _resiliencePipeline;
    private readonly ILogger<KeyVaultSecretProvider> _logger;

    /// <summary>
    ///     Uses your own client. Retries are governed by the client's <c>Retry</c> options.
    /// </summary>
    public KeyVaultSecretProvider(SecretClient secretClient)
        : this(secretClient, ResiliencePipeline.Empty, NullLogger<KeyVaultSecretProvider>.Instance)
    {
    }

    public KeyVaultSecretProvider(SecretClient secretClient, ResiliencePipeline resiliencePipeline)
        : this(secretClient, resiliencePipeline, NullLogger<KeyVaultSecretProvider>.Instance)
    {
    }

    public KeyVaultSecretProvider(SecretClient secretClient, ResiliencePipeline resiliencePipeline, ILogger<KeyVaultSecretProvider> logger)
    {
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
        _resiliencePipeline = resiliencePipeline ?? throw new ArgumentNullException(nameof(resiliencePipeline));
        _logger = logger ?? NullLogger<KeyVaultSecretProvider>.Instance;
    }

    public KeyVaultSecretProvider(string keyVaultName, TokenCredential credential)
        : this(keyVaultName, credential, NullLogger<KeyVaultSecretProvider>.Instance)
    {
    }

    public KeyVaultSecretProvider(string keyVaultName, TokenCredential credential, ILogger<KeyVaultSecretProvider> logger)
        : this(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential, logger)
    {
    }

    /// <summary>
    ///     Uses the full vault address, e.g. for sovereign clouds.
    /// </summary>
    public KeyVaultSecretProvider(Uri vaultUri, TokenCredential credential, ILogger<KeyVaultSecretProvider> logger)
        : this(new SecretClient(vaultUri, credential, ResiliencePipelineProvider.WithoutSdkRetries(new SecretClientOptions())),
               ResiliencePipelineProvider.GetKeyVaultPipeline(),
               logger)
    {
    }

    internal Uri? VaultUri => _secretClient.VaultUri;

    #region Secret Operations

    public Task<string> GetSecretValueAsync(string secretName)
        => GetSecretValueAsync(secretName, CancellationToken.None);

    public Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken)
        => ExecuteAsync("obtener", secretName, null, async ct =>
        {
            var secret = await _secretClient.GetSecretAsync(secretName, null, ct);
            return secret.Value.Value;
        }, cancellationToken);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
        => GetSecretVersionValueAsync(secretName, secretVersion, CancellationToken.None);

    public Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken)
        => ExecuteAsync("obtener", secretName, secretVersion, async ct =>
        {
            var secret = await _secretClient.GetSecretAsync(secretName, secretVersion, ct);
            return secret.Value.Value;
        }, cancellationToken);

    public Task SetSecretValueAsync(string secretName, string secretValue)
        => SetSecretValueAsync(secretName, secretValue, CancellationToken.None);

    public Task SetSecretValueAsync(string secretName, string secretValue, CancellationToken cancellationToken)
        => ExecuteAsync("guardar", secretName, null, async ct =>
        {
            await _secretClient.SetSecretAsync(secretName, secretValue, ct);
            return true;
        }, cancellationToken);

    public Task DeleteSecretAsync(string secretName)
        => DeleteSecretAsync(secretName, CancellationToken.None);

    /// <summary>
    ///     Starts deleting a secret. It does not wait for Key Vault to finish the operation.
    /// </summary>
    public Task DeleteSecretAsync(string secretName, CancellationToken cancellationToken)
        => ExecuteAsync("eliminar", secretName, null, async ct =>
        {
            await _secretClient.StartDeleteSecretAsync(secretName, ct);
            return true;
        }, cancellationToken, LogLevel.Warning);

    public Task PurgeSecretAsync(string secretName)
        => PurgeSecretAsync(secretName, CancellationToken.None);

    public Task PurgeSecretAsync(string secretName, CancellationToken cancellationToken)
        => ExecuteAsync("purgar", secretName, null, async ct =>
        {
            await _secretClient.PurgeDeletedSecretAsync(secretName, ct);
            return true;
        }, cancellationToken, LogLevel.Warning);

    #endregion

    /// <summary>
    ///     Runs a Key Vault call through the resilience pipeline with uniform logging and error mapping.
    ///     Cancellation requested by the caller is propagated untouched.
    /// </summary>
    private async Task<T> ExecuteAsync<T>(string operation, string secretName, string? secretVersion,
        Func<CancellationToken, ValueTask<T>> action, CancellationToken cancellationToken,
        LogLevel startLevel = LogLevel.Debug)
    {
        var versionLabel = secretVersion ?? "actual";
        _logger.Log(startLevel, "Iniciando operación '{Operation}' del secreto '{SecretName}' (versión: {SecretVersion}) en '{VaultUri}'.",
            operation, secretName, versionLabel, _secretClient.VaultUri);
        try
        {
            var result = await _resiliencePipeline.ExecuteAsync(action, cancellationToken);
            _logger.LogInformation("Operación '{Operation}' del secreto '{SecretName}' (versión: {SecretVersion}) completada con éxito en '{VaultUri}'.",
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
                "Fallo en Azure Key Vault al {Operation} el secreto '{SecretName}' (versión: {SecretVersion}) en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.",
                operation, secretName, versionLabel, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", GetRequestId(ex));
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (AuthenticationFailedException ex)
        {
            _logger.LogError(ex, "No se pudo autenticar en Azure al {Operation} el secreto '{SecretName}' en '{VaultUri}'.",
                operation, secretName, _secretClient.VaultUri);
            throw new KeyVaultAuthenticationException(
                $"No se pudo autenticar en Azure al {operation} el secreto '{secretName}'.", ex);
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al {Operation} el secreto '{SecretName}' (versión: {SecretVersion}) en '{VaultUri}'.",
                operation, secretName, versionLabel, _secretClient.VaultUri);
            throw new InvalidOperationException(secretVersion is null
                ? $"Error inesperado al {operation} el secreto '{secretName}'."
                : $"Error inesperado al {operation} la versión '{secretVersion}' del secreto '{secretName}'.", ex);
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
