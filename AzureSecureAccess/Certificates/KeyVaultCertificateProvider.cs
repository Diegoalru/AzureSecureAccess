using System.Security.Cryptography.X509Certificates;
using System.Text;
using Azure.Core;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Retrieves X509 certificates stored in Azure Key Vault.
///     Downloads the full certificate (with a private key) via the Key Vault Secrets API.
/// </summary>
public class KeyVaultCertificateProvider : ICertificateProvider
{
    private readonly CertificateClient _certificateClient;
    private readonly SecretClient _secretClient;

    public KeyVaultCertificateProvider(string keyVaultName, TokenCredential credential)
    {
        var keyVaultUri = new Uri($"https://{keyVaultName}.vault.azure.net/");
        _certificateClient = new CertificateClient(keyVaultUri, credential);
        _secretClient = new SecretClient(keyVaultUri, credential);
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
            var response = await _certificateClient.GetCertificateAsync(certificateName);
            return response.Value;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Error al obtener el certificado '{certificateName}'.", ex);
        }
    }

    /// <summary>
    ///     Downloads the full certificate (with a private key) from Key Vault.
    /// </summary>
    public async Task<X509Certificate2> DownloadCertificateWithPrivateKeyAsync(string certificateName)
    {
        try
        {
            // Step 1: Get certificate metadata to find the secret identifier
            var cert = await _certificateClient.GetCertificateAsync(certificateName);
            
            // The SecretId is a URI: https://vault.azure.net/secrets/secret-name/version
            // We need the secret name (segment at index 2)
            var secretName = cert.Value.SecretId.Segments[2].TrimEnd('/');

            // Step 2: Download the secret (which contains the full PFX/PEM)
            var secret = await _secretClient.GetSecretAsync(secretName);
            var secretValue = secret.Value;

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
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Error al descargar el certificado '{certificateName}' con clave privada.", ex);
        }
    }
}