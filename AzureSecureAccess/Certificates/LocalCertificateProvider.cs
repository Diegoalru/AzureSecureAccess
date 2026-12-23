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
    private readonly string? _password;
    private readonly ILogger<LocalCertificateProvider> _logger;

    private LocalCertificateProvider(string? certificatePath, string? password, string? thumbprint, ILogger<LocalCertificateProvider>? logger)
    {
        _certificatePath = certificatePath;
        _password = password;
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
        return new LocalCertificateProvider(certificatePath, null, null, logger);
    }

    /// <summary>
    ///     Creates a provider that loads a password-protected PKCS#12 (.pfx) or PEM file.
    /// </summary>
    public static LocalCertificateProvider FromFile(string certificatePath, string password, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(certificatePath, password, null, logger);
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from the OS certificate store by thumbprint.
    /// </summary>
    public static LocalCertificateProvider FromStore(string thumbprint, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(null, null, thumbprint, logger);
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
            var certificate = CertificateLoader.Load(File.ReadAllBytes(certificatePath), _password);
            _logger.LogInformation("Certificado cargado desde archivo: '{CertificatePath}' (clave privada: {HasPrivateKey}).",
                certificatePath, certificate.HasPrivateKey);
            return certificate;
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