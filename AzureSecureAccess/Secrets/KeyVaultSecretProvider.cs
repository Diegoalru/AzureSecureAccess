using System;
using Azure.Core;
using Azure.Security.KeyVault.Secrets;

namespace AzureSecureAccess.Secrets;

public class KeyVaultSecretProvider : ISecretManager
{
    private readonly SecretClient _secretClient;

    public KeyVaultSecretProvider(SecretClient secretClient)
    {
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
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
            var secret = await _secretClient.GetSecretAsync(secretName, null, default);
            return secret.Value.Value;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al obtener el secreto '{secretName}'.", ex);
        }
    }

    public async Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion)
    {
        try
        {
            var secret = await _secretClient.GetSecretAsync(secretName, secretVersion, default);
            return secret.Value.Value;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Error al obtener la versión '{secretVersion}' del secreto '{secretName}'.", ex);
        }
    }

    public async Task SetSecretValueAsync(string secretName, string secretValue)
    {
        try
        {
            await _secretClient.SetSecretAsync(secretName, secretValue);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al guardar el secreto '{secretName}'.", ex);
        }
    }

    public async Task DeleteSecretAsync(string secretName)
    {
        try
        {
            await _secretClient.StartDeleteSecretAsync(secretName);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al eliminar el secreto '{secretName}'.", ex);
        }
    }

    public async Task PurgeSecretAsync(string secretName)
    {
        try
        {
            await _secretClient.PurgeDeletedSecretAsync(secretName);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al purgar el secreto '{secretName}'.", ex);
        }
    }

    #endregion
}