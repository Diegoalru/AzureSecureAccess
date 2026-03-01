using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Resilience;
using Polly;

namespace AzureSecureAccess.Secrets;

public class KeyVaultSecretProvider : ISecretManager
{
    private readonly SecretClient _secretClient;
    private readonly ResiliencePipeline _resiliencePipeline;

    public KeyVaultSecretProvider(SecretClient secretClient)
        : this(secretClient, ResiliencePipelineProvider.GetKeyVaultPipeline())
    {
    }

    public KeyVaultSecretProvider(SecretClient secretClient, ResiliencePipeline resiliencePipeline)
    {
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
        _resiliencePipeline = resiliencePipeline ?? throw new ArgumentNullException(nameof(resiliencePipeline));
    }

    public KeyVaultSecretProvider(string keyVaultName, TokenCredential credential)
        : this(new SecretClient(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential))
    {
    }

    #region Secret Operations

    public async Task<string> GetSecretValueAsync(string secretName)
    {
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var secret = await _secretClient.GetSecretAsync(secretName, null, ct);
                return secret.Value.Value;
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException($"Error inesperado al obtener el secreto '{secretName}'.", ex);
        }
    }

    public async Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
    {
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var secret = await _secretClient.GetSecretAsync(secretName, secretVersion, ct);
                return secret.Value.Value;
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException(
                $"Error inesperado al obtener la versión '{secretVersion}' del secreto '{secretName}'.", ex);
        }
    }

    public async Task SetSecretValueAsync(string secretName, string secretValue)
    {
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.SetSecretAsync(secretName, secretValue, ct);
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException($"Error inesperado al guardar el secreto '{secretName}'.", ex);
        }
    }

    public async Task DeleteSecretAsync(string secretName)
    {
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.StartDeleteSecretAsync(secretName, ct);
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException($"Error inesperado al eliminar el secreto '{secretName}'.", ex);
        }
    }

    public async Task PurgeSecretAsync(string secretName)
    {
        try
        {
            await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                await _secretClient.PurgeDeletedSecretAsync(secretName, ct);
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, secretName, "secreto");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException($"Error inesperado al purgar el secreto '{secretName}'.", ex);
        }
    }

    #endregion
}