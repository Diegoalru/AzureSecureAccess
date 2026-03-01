using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Secrets;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class KeyVaultSecretProviderTests
{
    [Fact]
    public async Task GetSecretValueAsync_Roundtrip()
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        if (!settings.ShouldRun)
            throw new Exception($"$XunitDynamicSkip${settings.SkipReason}");

        if (string.IsNullOrWhiteSpace(settings.KeyVaultName))
            throw new Exception("$XunitDynamicSkip$AZURE_KEYVAULT_NAME is required for Key Vault secret tests.");

        var credential = new ClientSecretCredential(
            settings.TenantId!,
            settings.ClientId!,
            settings.ClientSecret!);

        var secretName = $"test-secret-{Guid.NewGuid():N}";
        var secretValue = $"value-{Guid.NewGuid():N}";

        var provider = new KeyVaultSecretProvider(settings.KeyVaultName, credential);
        var secretClient = new SecretClient(
            new Uri($"https://{settings.KeyVaultName}.vault.azure.net/"),
            credential);

        try
        {
            await provider.SetSecretValueAsync(secretName, secretValue);

            var latest = await provider.GetSecretValueAsync(secretName);
            Assert.Equal(secretValue, latest);

            var secret = await secretClient.GetSecretAsync(secretName);
            var version = secret.Value.Properties.Version!;

            var byVersion = await provider.GetSecretVersionValueAsync(secretName, version);
            Assert.Equal(secretValue, byVersion);
        }
        finally
        {
            await TryDeleteSecretAsync(secretClient, secretName);
        }
    }

    private static async Task TryDeleteSecretAsync(SecretClient secretClient, string secretName)
    {
        try
        {
            await secretClient.StartDeleteSecretAsync(secretName);
        }
        catch (RequestFailedException)
        {
            return;
        }

        try
        {
            await secretClient.PurgeDeletedSecretAsync(secretName);
        }
        catch (RequestFailedException)
        {
            // Purge may be disabled or not permitted.
        }
    }
}
