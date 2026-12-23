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
    private readonly StoreLocation _storeLocation;
    private readonly ILogger<LocalCertificateProvider> _logger;

    private LocalCertificateProvider(string? certificatePath, string? password, string? thumbprint,
        StoreLocation storeLocation, ILogger<LocalCertificateProvider>? logger)
    {
        _storeLocation = storeLocation;
        _certificatePath = certificatePath;
        _password = password;
        _thumbprint = thumbprint;
        _logger = logger ?? NullLogger<LocalCertificateProvider>.Instance;
    }

    /// <summary>
    ///     Same as <see cref="GetCertificate" />. The identifier is ignored: the source was set when creating the provider.
    /// </summary>
    public Task<X509Certificate2> GetCertificateAsync(string identifier, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // identifier is ignored — the source was configured at construction time.
        // This keeps the interface uniform with KeyVaultCertificateProvider.
        if (!string.IsNullOrEmpty(identifier))
        {
            _logger.LogWarning("Identifier '{Identifier}' was ignored. LocalCertificateProvider uses the source set when it was created.", identifier);
        }
        return Task.FromResult(GetCertificate());
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from a file path.
    /// </summary>
    public static LocalCertificateProvider FromFile(string certificatePath, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(certificatePath, null, null, default, logger);
    }

    /// <summary>
    ///     Creates a provider that loads a password-protected PKCS#12 (.pfx) or PEM file.
    /// </summary>
    public static LocalCertificateProvider FromFile(string certificatePath, string password, ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(certificatePath, password, null, default, logger);
    }

    /// <summary>
    ///     Creates a provider that loads a certificate from the current user's personal store by thumbprint.
    /// </summary>
    public static LocalCertificateProvider FromStore(string thumbprint, ILogger<LocalCertificateProvider>? logger = null)
    {
        return FromStore(thumbprint, StoreLocation.CurrentUser, logger);
    }

    /// <summary>
    ///     Same, choosing the store. Services and IIS sites usually need <see cref="StoreLocation.LocalMachine" />, which
    ///     only exists on Windows for personal certificates.
    /// </summary>
    public static LocalCertificateProvider FromStore(string thumbprint, StoreLocation storeLocation,
        ILogger<LocalCertificateProvider>? logger = null)
    {
        return new LocalCertificateProvider(null, null, thumbprint, storeLocation, logger);
    }

    /// <summary>
    ///     Synchronous certificate retrieval for scenarios that don't require async.
    /// </summary>
    public X509Certificate2 GetCertificate()
    {
        if (!string.IsNullOrEmpty(_certificatePath))
        {
            _logger.LogDebug("Loading certificate from file '{CertificatePath}'.", _certificatePath);
            if (!File.Exists(_certificatePath))
            {
                _logger.LogError("Certificate file does not exist: '{CertificatePath}'.", _certificatePath);
                throw new InvalidOperationException(
                    $"Certificate file does not exist: {_certificatePath}");
            }

            return LoadCertificateFromFile(_certificatePath);
        }

        if (!string.IsNullOrEmpty(_thumbprint))
        {
            _logger.LogDebug("Looking up certificate with thumbprint '{Thumbprint}'.", _thumbprint);
            return GetCertificateFromStore(_thumbprint);
        }

        _logger.LogError("No file path or thumbprint was set for the certificate.");
        throw new InvalidOperationException(
            "No file path or thumbprint was set for the certificate.");
    }

    private X509Certificate2 LoadCertificateFromFile(string certificatePath)
    {
        try
        {
            var certificate = CertificateLoader.Load(File.ReadAllBytes(certificatePath), _password);
            _logger.LogInformation("Loaded certificate from file '{CertificatePath}' (private key: {HasPrivateKey}).",
                certificatePath, certificate.HasPrivateKey);
            return certificate;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load certificate from file: '{CertificatePath}'.", certificatePath);
            throw new InvalidOperationException(
                $"Failed to load certificate from file: {certificatePath}", ex);
        }
    }

    private X509Certificate2 GetCertificateFromStore(string thumbprint)
    {
        try
        {
            using var x509Store = new X509Store(StoreName.My, _storeLocation);
            x509Store.Open(OpenFlags.ReadOnly);

            var certificate = x509Store.Certificates
                .Find(X509FindType.FindByThumbprint, thumbprint, false)
                .SingleOrDefault();

            if (certificate == null)
            {
                _logger.LogError("No certificate with thumbprint '{Thumbprint}' was found in the {StoreLocation} store.", thumbprint, _storeLocation);
                throw new InvalidOperationException(
                    $"No certificate with thumbprint {thumbprint} was found in the {_storeLocation} store.");
            }

            _logger.LogInformation("Found certificate with thumbprint '{Thumbprint}'.", thumbprint);
            return certificate;
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to read certificate with thumbprint '{Thumbprint}' from the store.", thumbprint);
            throw new InvalidOperationException(
                "Failed to read the certificate from the store.", ex);
        }
    }
}