using System.Security.Cryptography.X509Certificates;
using System.Text;
using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Resilience;
using Polly;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Retrieves X509 certificates stored in Azure Key Vault.
///     Downloads the full certificate (with a private key) via the Key Vault Secrets API.
/// </summary>
public class KeyVaultCertificateProvider : ICertificateProvider
{
    private readonly CertificateClient _certificateClient;
    private readonly SecretClient _secretClient;
    private readonly ResiliencePipeline _resiliencePipeline;

    public KeyVaultCertificateProvider(string keyVaultName, TokenCredential credential)
        : this(keyVaultName, credential, ResiliencePipelineProvider.GetKeyVaultPipeline())
    {
    }

    public KeyVaultCertificateProvider(string keyVaultName, TokenCredential credential,
        ResiliencePipeline resiliencePipeline)
        : this(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential, resiliencePipeline)
    {
    }

    public KeyVaultCertificateProvider(Uri vaultUri, TokenCredential credential,
        ResiliencePipeline resiliencePipeline)
        : this(new CertificateClient(vaultUri, credential), new SecretClient(vaultUri, credential),
            resiliencePipeline)
    {
    }

    public KeyVaultCertificateProvider(CertificateClient certificateClient, SecretClient secretClient,
        ResiliencePipeline resiliencePipeline)
    {
        _certificateClient = certificateClient ?? throw new ArgumentNullException(nameof(certificateClient));
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
        _resiliencePipeline = resiliencePipeline ?? throw new ArgumentNullException(nameof(resiliencePipeline));
    }

    /// <summary>
    ///     Gets a certificate by name. Downloads the full certificate with a private key.
    /// </summary>
    public async Task<X509Certificate2> GetCertificateAsync(string identifier)
    {
        return await DownloadCertificateWithPrivateKeyAsync(identifier);
    }

    /// <summary>
    ///     Gets certificate metadata (public key only) from Key Vault.
    /// </summary>
    public async Task<KeyVaultCertificateWithPolicy> GetCertificateMetadataAsync(string certificateName)
    {
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var response = await _certificateClient.GetCertificateAsync(certificateName, ct);
                return response.Value;
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, certificateName, "certificado");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException(
                $"Error inesperado al obtener el certificado '{certificateName}'.", ex);
        }
    }

    /// <summary>
    ///     Downloads the full certificate (with a private key) from Key Vault.
    /// </summary>
    public async Task<X509Certificate2> DownloadCertificateWithPrivateKeyAsync(string certificateName)
    {
        try
        {
            return await _resiliencePipeline.ExecuteAsync(async ct =>
            {
                // Step 1: Get certificate metadata to find the secret identifier
                var certResponse = await _certificateClient.GetCertificateAsync(certificateName, ct);
                var cert = certResponse.Value;

                // The SecretId is a URI: https://vault.azure.net/secrets/secret-name/version
                // We need the secret name (segment at index 2)
                var secretName = cert.SecretId.Segments[2].TrimEnd('/');

                // Step 2: Download the secret (which contains the full PFX/PEM)
                var secretResponse = await _secretClient.GetSecretAsync(secretName, null, ct);
                var secretValue = secretResponse.Value;

                if (secretValue.Properties.ContentType == "application/x-pkcs12")
                {
                    var pfxBytes = Convert.FromBase64String(secretValue.Value);
#if NET9_0_OR_GREATER
                    return X509CertificateLoader.LoadPkcs12(pfxBytes, null);
#else
                    return new X509Certificate2(pfxBytes);
#endif
                }

                if (secretValue.Properties.ContentType == "application/x-pem-file")
                {
#if NET9_0_OR_GREATER
                    return X509CertificateLoader.LoadCertificate(
                        Encoding.UTF8.GetBytes(secretValue.Value));
#else
                    return new X509Certificate2(
                        Encoding.UTF8.GetBytes(secretValue.Value));
#endif
                }

                throw new InvalidOperationException(
                    $"Tipo de contenido no soportado: '{secretValue.Properties.ContentType}'. " +
                    "Se esperaba 'application/x-pkcs12' o 'application/x-pem-file'.");
            });
        }
        catch (RequestFailedException ex)
        {
            throw ResiliencePipelineProvider.MapException(ex, certificateName, "certificado");
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            throw new InvalidOperationException(
                $"Error inesperado al descargar el certificado '{certificateName}' con clave privada.", ex);
        }
    }
}