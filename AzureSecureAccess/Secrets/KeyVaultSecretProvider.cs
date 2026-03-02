using Azure;
using Azure.Core;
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

    public KeyVaultSecretProvider(SecretClient secretClient)
        : this(secretClient, ResiliencePipelineProvider.GetKeyVaultPipeline(), NullLogger<KeyVaultSecretProvider>.Instance)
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
        : this(new SecretClient(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential), 
               ResiliencePipelineProvider.GetKeyVaultPipeline(), 
               NullLogger<KeyVaultSecretProvider>.Instance)
    {
    }

    public KeyVaultSecretProvider(string keyVaultName, TokenCredential credential, ILogger<KeyVaultSecretProvider> logger)
        : this(new SecretClient(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential), 
               ResiliencePipelineProvider.GetKeyVaultPipeline(), 
               logger)
    {
    }

    #region Secret Operations

    public async Task<string> GetSecretValueAsync(string secretName)
    {
        _logger.LogDebug("Iniciando recuperación del secreto '{SecretName}' desde '{VaultUri}'.", 
            secretName, _secretClient.VaultUri);
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var secret = await _secretClient.GetSecretAsync(secretName, null, ct);
                _logger.LogInformation("Secreto '{SecretName}' recuperado con éxito desde '{VaultUri}'.", 
                    secretName, _secretClient.VaultUri);
                return secret.Value.Value;
            });
        }
        catch (RequestFailedException ex)
        {
            var requestId = ex.Data["RequestId"]?.ToString();
            if (string.IsNullOrEmpty(requestId))
            {
                ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);
            }
            var correlationId = requestId ?? "N/A";

            _logger.LogError(ex, 
                "Fallo en Azure Key Vault al acceder al secreto '{SecretName}' en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.", 
                secretName, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", correlationId);
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al obtener el secreto '{SecretName}' desde '{VaultUri}'.", 
                secretName, _secretClient.VaultUri);
            throw new InvalidOperationException($"Error inesperado al obtener el secreto '{secretName}'.", ex);
        }
    }

    public async Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
    {
        _logger.LogDebug("Iniciando recuperación de la versión '{SecretVersion}' del secreto '{SecretName}' desde '{VaultUri}'.", 
            secretVersion, secretName, _secretClient.VaultUri);
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var secret = await _secretClient.GetSecretAsync(secretName, secretVersion, ct);
                _logger.LogInformation("Versión '{SecretVersion}' del secreto '{SecretName}' recuperada con éxito desde '{VaultUri}'.", 
                    secretVersion, secretName, _secretClient.VaultUri);
                return secret.Value.Value;
            });
        }
        catch (RequestFailedException ex)
        {
            var requestId = ex.Data["RequestId"]?.ToString();
            if (string.IsNullOrEmpty(requestId))
            {
                ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);
            }
            var correlationId = requestId ?? "N/A";

            _logger.LogError(ex, 
                "Fallo en Azure Key Vault al acceder a la versión '{SecretVersion}' del secreto '{SecretName}' en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.", 
                secretVersion, secretName, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", correlationId);
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al obtener la versión '{SecretVersion}' del secreto '{SecretName}' desde '{VaultUri}'.", 
                secretVersion, secretName, _secretClient.VaultUri);
            throw new InvalidOperationException(
                $"Error inesperado al obtener la versión '{secretVersion}' del secreto '{secretName}'.", ex);
        }
    }

    public async Task SetSecretValueAsync(string secretName, string secretValue)
    {
        _logger.LogDebug("Iniciando guardado del secreto '{SecretName}' en '{VaultUri}'.", 
            secretName, _secretClient.VaultUri);
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.SetSecretAsync(secretName, secretValue, ct);
                _logger.LogInformation("Secreto '{SecretName}' guardado con éxito en '{VaultUri}'.", 
                    secretName, _secretClient.VaultUri);
            });
        }
        catch (RequestFailedException ex)
        {
            var requestId = ex.Data["RequestId"]?.ToString();
            if (string.IsNullOrEmpty(requestId))
            {
                ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);
            }
            var correlationId = requestId ?? "N/A";

            _logger.LogError(ex, 
                "Fallo en Azure Key Vault al guardar el secreto '{SecretName}' en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.", 
                secretName, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", correlationId);
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al guardar el secreto '{SecretName}' en '{VaultUri}'.", 
                secretName, _secretClient.VaultUri);
            throw new InvalidOperationException($"Error inesperado al guardar el secreto '{secretName}'.", ex);
        }
    }

    public async Task DeleteSecretAsync(string secretName)
    {
        _logger.LogWarning("Iniciando eliminación del secreto '{SecretName}' en '{VaultUri}'.", 
            secretName, _secretClient.VaultUri);
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.StartDeleteSecretAsync(secretName, ct);
                _logger.LogInformation("Operación de eliminación iniciada para el secreto '{SecretName}' en '{VaultUri}'.", 
                    secretName, _secretClient.VaultUri);
            });
        }
        catch (RequestFailedException ex)
        {
            var requestId = ex.Data["RequestId"]?.ToString();
            if (string.IsNullOrEmpty(requestId))
            {
                ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);
            }
            var correlationId = requestId ?? "N/A";

            _logger.LogError(ex, 
                "Fallo en Azure Key Vault al acceder al secreto '{SecretName}' en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.", 
                secretName, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", correlationId);
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al eliminar el secreto '{SecretName}' en '{VaultUri}'.", 
                secretName, _secretClient.VaultUri);
            throw new InvalidOperationException($"Error inesperado al eliminar el secreto '{secretName}'.", ex);
        }
    }

    public async Task PurgeSecretAsync(string secretName)
    {
        _logger.LogWarning("Iniciando purga definitiva del secreto '{SecretName}' en '{VaultUri}'.", 
            secretName, _secretClient.VaultUri);
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.PurgeDeletedSecretAsync(secretName, ct);
                _logger.LogInformation("Secreto '{SecretName}' purgado con éxito de '{VaultUri}'.", 
                    secretName, _secretClient.VaultUri);
            });
        }
        catch (RequestFailedException ex)
        {
            var requestId = ex.Data["RequestId"]?.ToString();
            if (string.IsNullOrEmpty(requestId))
            {
                ex.GetRawResponse()?.Headers.TryGetValue("x-ms-request-id", out requestId);
            }
            var correlationId = requestId ?? "N/A";

            _logger.LogError(ex, 
                "Fallo en Azure Key Vault al acceder al secreto '{SecretName}' en '{VaultUri}'. Status: {Status}, ErrorCode: {ErrorCode}, RequestId: {RequestId}.", 
                secretName, _secretClient.VaultUri, ex.Status, ex.ErrorCode ?? "N/A", correlationId);
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Error inesperado al purgar el secreto '{SecretName}' de '{VaultUri}'.", 
                secretName, _secretClient.VaultUri);
            throw new InvalidOperationException($"Error inesperado al purgar el secreto '{secretName}'.", ex);
        }
    }

    #endregion
}