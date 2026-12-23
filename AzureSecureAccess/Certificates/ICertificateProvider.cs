using System.Security.Cryptography.X509Certificates;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Abstraction for retrieving X509 certificates from any source.
/// </summary>
public interface ICertificateProvider
{
    /// <summary>
    ///     Gets a certificate. The caller disposes it.
    /// </summary>
    Task<X509Certificate2> GetCertificateAsync(string identifier, CancellationToken cancellationToken = default);
}
