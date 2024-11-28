using System.Security.Cryptography.X509Certificates;

namespace AzureSecureAccess.Providers;

/// <summary>
/// Provides methods to retrieve an X509 certificate either from a file path or the certificate store.
/// </summary>
public class CertificateProvider
{
    /// <summary>
    /// Retrieves the X509 certificate based on the configuration.
    /// </summary>
    /// <returns>The X509 certificate.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when neither the certificate path nor the thumbprint is configured, or when the certificate cannot be found.
    /// </exception>
    public static X509Certificate2 GetCertificate(string certificatePath, string thumbprint)
    {
        if (!string.IsNullOrEmpty(certificatePath))
        {
            if (!File.Exists(certificatePath))
                throw new InvalidOperationException($"El archivo de certificado no existe en la ruta especificada: {certificatePath}");

            return LoadCertificateFromFile(certificatePath);
        }

        if (!string.IsNullOrEmpty(thumbprint))
        {
            return GetCertificateFromStore(thumbprint);
        }

        throw new InvalidOperationException("No se pudo encontrar el certificado. Configure 'AzureADCertPath' o 'AzureADCertThumbprint'.");
    }

    /// <summary>
    /// Loads an X509 certificate from a file path.
    /// </summary>
    /// <param name="certificatePath">The path to the certificate file.</param>
    /// <returns>The loaded X509 certificate.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the certificate cannot be loaded.</exception>
    private static X509Certificate2 LoadCertificateFromFile(string certificatePath)
    {
        try
        {
            #if NET9_0 
            var certificate = X509CertificateLoader.LoadCertificateFromFile(certificatePath);
            #else
            var certificate = File.ReadAllBytes(certificatePath);
            #endif
            
            if (certificate == null)
                throw new InvalidOperationException("No se pudo cargar el certificado desde el archivo.");
            
            return new X509Certificate2(certificate);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al cargar el certificado desde el archivo: {ex.Message}");
        }
    }

    /// <summary>
    /// Retrieves an X509 certificate from the certificate store using the specified thumbprint.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate to retrieve.</param>
    /// <returns>The X509 certificate.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the certificate cannot be found in the store.</exception>
    private static X509Certificate2 GetCertificateFromStore(string thumbprint)
    {
        try
        {
            using var x509Store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            x509Store.Open(OpenFlags.ReadOnly);

            var certificate = x509Store.Certificates
                .Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false)
                .SingleOrDefault();

            if (certificate == null)
                throw new InvalidOperationException($"No se encontró ningún certificado con el huellado: {thumbprint}");

            return certificate;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Error al recuperar el certificado del almacén: {ex.Message}");
        }
    }
}
