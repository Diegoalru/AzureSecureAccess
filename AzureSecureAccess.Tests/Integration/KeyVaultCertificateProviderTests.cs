using System.Security.Cryptography.X509Certificates;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using AzureSecureAccess.Certificates;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class KeyVaultCertificateProviderTests
{
    [Fact]
    public async Task GetCertificateAsync_DownloadsPrivateKey()
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        if (!settings.ShouldRun)
            throw new Exception($"$XunitDynamicSkip${settings.SkipReason}");

        if (string.IsNullOrWhiteSpace(settings.KeyVaultName))
            throw new Exception("$XunitDynamicSkip$AZURE_KEYVAULT_NAME is required for Key Vault certificate tests.");

        var credential = new ClientSecretCredential(
            settings.TenantId!,
            settings.ClientId!,
            settings.ClientSecret!);

        var certificateName = $"test-cert-{Guid.NewGuid():N}";
        var subject = $"CN={certificateName}";

        var certificateClient = new CertificateClient(
            new Uri($"https://{settings.KeyVaultName}.vault.azure.net/"),
            credential);

        var provider = new KeyVaultCertificateProvider(settings.KeyVaultName, credential);

        try
        {
            var policy = new CertificatePolicy("Self", subject)
            {
                Exportable = true,
                KeyType = "RSA",
                KeySize = 2048,
                ReuseKey = false
            };

            var operation = await certificateClient.StartCreateCertificateAsync(certificateName, policy);
            await operation.WaitForCompletionAsync();

            // Give Azure a short moment to sync the secret creation
            await Task.Delay(TimeSpan.FromSeconds(2));

            var certificate = await provider.GetCertificateAsync(certificateName);

            Assert.NotNull(certificate);
            Assert.True(certificate.HasPrivateKey);
            Assert.Contains(subject, certificate.Subject, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            await TryDeleteCertificateAsync(certificateClient, certificateName);
        }
    }

    private static async Task TryDeleteCertificateAsync(CertificateClient certificateClient, string certificateName)
    {
        try
        {
            await certificateClient.StartDeleteCertificateAsync(certificateName);
        }
        catch (RequestFailedException)
        {
            return;
        }

        try
        {
            await certificateClient.PurgeDeletedCertificateAsync(certificateName);
        }
        catch (RequestFailedException)
        {
            // Purge may be disabled or not permitted.
        }
    }
}
