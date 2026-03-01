using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Retrieves X509 certificates from the local file system or the OS certificate store.
/// </summary>
public class LocalCertificateProvider : ICertificateProvider
{
    private readonly string? _certificatePath;
    private readonly string? _thumbprint;
    private readonly ILogger<LocalCertificateProvider> _logger;

    private LocalCertificateProvider(string? certificatePath, string? thumbprint, ILogger<LocalCertificateProvider>? logger = null)
    {
        _certificatePath = certificatePath;
        _thumbprint = thumbprint;
        _logger = logger ?? NullLogger<LocalCertificateProvider>.Instance;
    }

    public Task<X509Certificate2> GetCertificateAsync(string identifier)
    {
        // identifier is ignored — the source was configured at construction time.
        // This keeps the interface uniform with KeyVaultCertificateProvider.
        if (!string.IsNullOrEmpty(identifier))
        {
            _logger.LogWarning("El identificador '{Identifier}' fue ignorado. LocalCertificateProvider utiliza la configuración establecida en su creación.", identifier);
        }
        return Task.FromResult(GetCertificate());
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from a file path.
    /// </summary>
    public static LocalCertificateProvider FromFile(string certificatePath, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(certificatePath, null, logger);
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from the OS certificate store by thumbprint.
    /// </summary>
    public static LocalCertificateProvider FromStore(string thumbprint, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(null, thumbprint, logger);
    }

    /// <summary>
    ///     Synchronous certificate retrieval for scenarios that don't require async.
    /// </summary>
    public X509Certificate2 GetCertificate()
    {
        if (!string.IsNullOrEmpty(_certificatePath))
        {
            _logger.LogDebug("Cargando certificado desde el archivo: '{CertificatePath}'.", _certificatePath);
            if (!File.Exists(_certificatePath))
            {
                _logger.LogError("El archivo de certificado no existe: '{CertificatePath}'.", _certificatePath);
                throw new InvalidOperationException(
                    $"El archivo de certificado no existe en la ruta especificada: {_certificatePath}");
            }

            return LoadCertificateFromFile(_certificatePath);
        }

        if (!string.IsNullOrEmpty(_thumbprint))
        {
            _logger.LogDebug("Recuperando certificado del almacén con huella: '{Thumbprint}'.", _thumbprint);
            return GetCertificateFromStore(_thumbprint);
        }

        _logger.LogError("Intento de recuperación de certificado sin configuración válida (ni ruta ni huella).");
        throw new InvalidOperationException(
            "No se configuró ni una ruta de archivo ni un thumbprint para el certificado.");
    }

    private X509Certificate2 LoadCertificateFromFile(string certificatePath)
    {
        try
        {
#if NET9_0_OR_GREATER
            // In .NET 9+, we must distinguish between standard certificates and PFX (PKCS#12)
            var extension = Path.GetExtension(certificatePath).ToLowerInvariant();
            if (extension is ".pfx" or ".p12")
            {
                // PKCS12 files usually have a password (empty string is common for tests)
                var cert = X509CertificateLoader.LoadPkcs12FromFile(certificatePath, null);
                _logger.LogInformation("Certificado PKCS#12 cargado desde archivo: '{CertificatePath}'.", certificatePath);
                return cert;
            }

            var baseCert = X509CertificateLoader.LoadCertificateFromFile(certificatePath);
            _logger.LogInformation("Certificado estándar cargado desde archivo: '{CertificatePath}'.", certificatePath);
            return baseCert;
#else
            var certificateBytes = File.ReadAllBytes(certificatePath);
            var cert = new X509Certificate2(certificateBytes);
            _logger.LogInformation("Certificado cargado desde archivo: '{CertificatePath}'.", certificatePath);
            return cert;
#endif
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error al cargar el certificado desde el archivo: '{CertificatePath}'.", certificatePath);
            throw new InvalidOperationException(
                $"Error al cargar el certificado desde el archivo: {certificatePath}", ex);
        }
    }

    private X509Certificate2 GetCertificateFromStore(string thumbprint)
    {
        try
        {
            using var x509Store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            x509Store.Open(OpenFlags.ReadOnly);

            var certificate = x509Store.Certificates
                .Find(X509FindType.FindByThumbprint, thumbprint, false)
                .SingleOrDefault();

            if (certificate == null)
            {
                _logger.LogError("No se encontró ningún certificado con la huella: '{Thumbprint}' en el almacén del usuario actual.", thumbprint);
                throw new InvalidOperationException(
                    $"No se encontró ningún certificado con la huella: {thumbprint}");
            }

            _logger.LogInformation("Certificado con huella '{Thumbprint}' recuperado con éxito del almacén.", thumbprint);
            return certificate;
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error al recuperar el certificado con huella '{Thumbprint}' del almacén.", thumbprint);
            throw new InvalidOperationException(
                "Error al recuperar el certificado del almacén.", ex);
        }
    }
}