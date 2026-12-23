using System.Security.Cryptography.X509Certificates;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Abstraction for retrieving X509 certificates from any source.
/// </summary>
public interface ICertificateProvider
{
    Task<X509Certificate2> GetCertificateAsync(string identifier);

    /// <summary>
    ///     Cancellable overload. The default implementation only checks the token before starting.
    /// </summary>
    Task<X509Certificate2> GetCertificateAsync(string identifier, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled<X509Certificate2>(cancellationToken)
            : GetCertificateAsync(identifier);
}