using System.Security.Cryptography.X509Certificates;
using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Observability;
using AzureSecureAccess.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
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
    private readonly ILogger<KeyVaultCertificateProvider> _logger;

    /// <summary>
    ///     Uses a vault of the public Azure cloud, by name.
    /// </summary>
    public KeyVaultCertificateProvider(string keyVaultName, TokenCredential credential,
        ILogger<KeyVaultCertificateProvider>? logger = null)
        : this(new Uri($"https://{keyVaultName}.vault.azure.net/"), credential, logger)
    {
    }

    /// <summary>
    ///     Uses the full vault address, e.g. for sovereign clouds.
    /// </summary>
    public KeyVaultCertificateProvider(Uri vaultUri, TokenCredential credential,
        ILogger<KeyVaultCertificateProvider>? logger = null)
        : this(new CertificateClient(vaultUri, credential, ResiliencePipelineProvider.WithoutSdkRetries(new CertificateClientOptions())),
            new SecretClient(vaultUri, credential, ResiliencePipelineProvider.WithoutSdkRetries(new SecretClientOptions())),
            ResiliencePipelineProvider.GetKeyVaultPipeline(), logger)
    {
    }

    /// <summary>
    ///     Uses your own clients. Without a pipeline, retries are governed by the <c>Retry</c> options of each client.
    /// </summary>
    /// <remarks>
    ///     When passing a pipeline, set <c>Retry.MaxRetries = 0</c> on the clients; otherwise the attempts of both layers
    ///     multiply.
    /// </remarks>
    public KeyVaultCertificateProvider(CertificateClient certificateClient, SecretClient secretClient,
        ResiliencePipeline? resiliencePipeline = null, ILogger<KeyVaultCertificateProvider>? logger = null)
    {
        _certificateClient = certificateClient ?? throw new ArgumentNullException(nameof(certificateClient));
        _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
        _resiliencePipeline = resiliencePipeline ?? ResiliencePipeline.Empty;
        _logger = logger ?? NullLogger<KeyVaultCertificateProvider>.Instance;
    }

    /// <summary>
    ///     Gets a certificate by name. Downloads the full certificate with a private key.
    /// </summary>
    public Task<X509Certificate2> GetCertificateAsync(string identifier, CancellationToken cancellationToken = default)
        => DownloadCertificateWithPrivateKeyAsync(identifier, cancellationToken);

    /// <summary>
    ///     Gets certificate metadata (public key only) from Key Vault.
    /// </summary>
    public async Task<KeyVaultCertificateWithPolicy> GetCertificateMetadataAsync(string certificateName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("Reading metadata of certificate '{CertificateName}' from '{VaultUri}'.", 
            certificateName, _certificateClient.VaultUri);
        try
        {
            return await Metrics.MeasureKeyVaultAsync("certificate", "read", () => _resiliencePipeline.ExecuteAsync(async ct =>
            {
                var response = await _certificateClient.GetCertificateAsync(certificateName, ct).ConfigureAwait(false);
                _logger.LogInformation("Read metadata of certificate '{CertificateName}'.", certificateName);
                return response.Value;
            }, cancellationToken)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RequestFailedException ex)
        {
            _logger.LogError(ex, "Failed to read metadata of certificate '{CertificateName}'. Status: {Status}.", 
                certificateName, ex.Status);
            throw ResiliencePipelineProvider.MapCertificateException(ex, certificateName);
        }
        catch (AuthenticationFailedException ex)
        {
            _logger.LogError(ex, "Could not authenticate to Azure to access certificate '{CertificateName}'.", certificateName);
            throw new KeyVaultAuthenticationException(
                $"Could not authenticate to Azure to access certificate '{certificateName}'.", ex);
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Unexpected error while reading certificate '{CertificateName}'.", certificateName);
            throw new InvalidOperationException(
                $"Unexpected error while reading certificate '{certificateName}'.", ex);
        }
    }

    /// <summary>
    ///     Null when the certificate has no expiration date.
    /// </summary>
    internal async Task<DateTimeOffset?> GetExpirationAsync(string certificateName, CancellationToken cancellationToken)
        => (await GetCertificateMetadataAsync(certificateName, cancellationToken).ConfigureAwait(false)).Properties.ExpiresOn;

    /// <summary>
    ///     Downloads the full certificate (with a private key) from Key Vault.
    /// </summary>
    public async Task<X509Certificate2> DownloadCertificateWithPrivateKeyAsync(string certificateName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("Downloading certificate '{CertificateName}' with its private key from '{VaultUri}'.", 
            certificateName, _certificateClient.VaultUri);
        try
        {
            return await Metrics.MeasureKeyVaultAsync("certificate", "download", () => _resiliencePipeline.ExecuteAsync(async ct =>
            {
                // Step 1: Get certificate metadata to find the secret identifier
                var certResponse = await _certificateClient.GetCertificateAsync(certificateName, ct).ConfigureAwait(false);
                var cert = certResponse.Value;

                // Use the official SDK class to parse the SecretId URI safely
                var identifier = new KeyVaultSecretIdentifier(cert.SecretId);
                var secretName = identifier.Name;

                _logger.LogDebug("Certificate '{CertificateName}' maps to secret '{SecretName}'.", 
                    certificateName, secretName);

                // Step 2: Download the secret (which contains the full PFX/PEM)
                var secretResponse = await _secretClient.GetSecretAsync(secretName, null, ct).ConfigureAwait(false);
                var secretValue = secretResponse.Value;

                if (secretValue.Properties.ContentType == "application/x-pkcs12")
                {
                    _logger.LogInformation("Downloaded certificate '{CertificateName}' (PKCS#12).", certificateName);
                    return CertificateLoader.LoadPkcs12(Convert.FromBase64String(secretValue.Value), null);
                }

                if (secretValue.Properties.ContentType == "application/x-pem-file")
                {
                    // Key Vault only includes the private key when the certificate is exportable.
                    var pemCertificate = CertificateLoader.LoadPem(secretValue.Value);
                    if (!pemCertificate.HasPrivateKey)
                    {
                        _logger.LogWarning("Certificate '{CertificateName}' (PEM) has no private key; it may not be exportable.",
                            certificateName);
                    }

                    _logger.LogInformation("Downloaded certificate '{CertificateName}' (PEM).", certificateName);
                    return pemCertificate;
                }

                _logger.LogError("Unsupported content type '{ContentType}' for certificate '{CertificateName}'.", 
                    secretValue.Properties.ContentType, certificateName);
                throw new InvalidOperationException(
                    $"Unsupported content type: '{secretValue.Properties.ContentType}'. " +
                    "Expected 'application/x-pkcs12' or 'application/x-pem-file'.");
            }, cancellationToken)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RequestFailedException ex)
        {
            _logger.LogError(ex, "Failed to download certificate '{CertificateName}'. Status: {Status}.", 
                certificateName, ex.Status);
            throw ResiliencePipelineProvider.MapCertificateException(ex, certificateName);
        }
        catch (AuthenticationFailedException ex)
        {
            _logger.LogError(ex, "Could not authenticate to Azure to access certificate '{CertificateName}'.", certificateName);
            throw new KeyVaultAuthenticationException(
                $"Could not authenticate to Azure to access certificate '{certificateName}'.", ex);
        }
        catch (Exception ex) when (ex is not KeyVaultException)
        {
            _logger.LogCritical(ex, "Unexpected error while downloading certificate '{CertificateName}'.", 
                certificateName);
            throw new InvalidOperationException(
                $"Unexpected error while downloading certificate '{certificateName}'.", ex);
        }
    }
}
