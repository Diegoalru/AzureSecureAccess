using System.Security.Cryptography.X509Certificates;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Retrieves X509 certificates from the local file system or the OS certificate store.
/// </summary>
public class LocalCertificateProvider : ICertificateProvider
{
    private readonly string? _certificatePath;
    private readonly string? _thumbprint;

    private LocalCertificateProvider(string? certificatePath, string? thumbprint)
    {
        _certificatePath = certificatePath;
        _thumbprint = thumbprint;
    }

    public Task<X509Certificate2> GetCertificateAsync(string identifier)
    {
        // identifier is ignored — the source was configured at construction time.
        // This keeps the interface uniform with KeyVaultCertificateProvider.
        return Task.FromResult(GetCertificate());
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from a file path.
    /// </summary>
    public static LocalCertificateProvider FromFile(string certificatePath)
    {
        return new LocalCertificateProvider(certificatePath, null);
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from the OS certificate store by thumbprint.
    /// </summary>
    public static LocalCertificateProvider FromStore(string thumbprint)
    {
        return new LocalCertificateProvider(null, thumbprint);
    }

    /// <summary>
    ///     Synchronous certificate retrieval for scenarios that don't require async.
    /// </summary>
    public X509Certificate2 GetCertificate()
    {
        if (!string.IsNullOrEmpty(_certificatePath))
        {
            if (!File.Exists(_certificatePath))
                throw new InvalidOperationException(
                    $"El archivo de certificado no existe en la ruta especificada: {_certificatePath}");

            return LoadCertificateFromFile(_certificatePath);
        }

        if (!string.IsNullOrEmpty(_thumbprint))
            return GetCertificateFromStore(_thumbprint);

        throw new InvalidOperationException(
            "No se configuró ni una ruta de archivo ni un thumbprint para el certificado.");
    }

    private static X509Certificate2 LoadCertificateFromFile(string certificatePath)
    {
        try
        {
#if NET9_0_OR_GREATER
            // In .NET 9+, we must distinguish between standard certificates and PFX (PKCS#12)
            var extension = Path.GetExtension(certificatePath).ToLowerInvariant();
            if (extension is ".pfx" or ".p12")
            {
                // PKCS12 files usually have a password (empty string is common for tests)
                return X509CertificateLoader.LoadPkcs12FromFile(certificatePath, null);
            }

            return X509CertificateLoader.LoadCertificateFromFile(certificatePath);
#else
            var certificateBytes = File.ReadAllBytes(certificatePath);
            return new X509Certificate2(certificateBytes);
#endif
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Error al cargar el certificado desde el archivo: {certificatePath}", ex);
        }
    }

    private static X509Certificate2 GetCertificateFromStore(string thumbprint)
    {
        try
        {
            using var x509Store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            x509Store.Open(OpenFlags.ReadOnly);

            var certificate = x509Store.Certificates
                .Find(X509FindType.FindByThumbprint, thumbprint, false)
                .SingleOrDefault();

            if (certificate == null)
                throw new InvalidOperationException(
                    $"No se encontró ningún certificado con la huella: {thumbprint}");

            return certificate;
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                "Error al recuperar el certificado del almacén.", ex);
        }
    }
}