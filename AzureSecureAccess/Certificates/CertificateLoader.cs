using System.Security.Cryptography.X509Certificates;

namespace AzureSecureAccess.Certificates;

/// <summary>
///     Loads certificates the same way on every target framework, from Key Vault or from disk.
/// </summary>
internal static class CertificateLoader
{
    /// <summary>
    ///     Detects PEM, PKCS#12 or a plain certificate from the content, not from the file extension.
    /// </summary>
    internal static X509Certificate2 Load(byte[] content, string? password)
    {
        var text = System.Text.Encoding.UTF8.GetString(content);
        if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
            return LoadPem(text, password);

        if (X509Certificate2.GetCertContentType(content) == X509ContentType.Pkcs12)
            return LoadPkcs12(content, password);

#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(content);
#else
        return new X509Certificate2(content);
#endif
    }

    /// <summary>
    ///     Loads the first certificate and its private key. Without a key, or when the key is encrypted and there is
    ///     no password, only the public certificate is returned.
    /// </summary>
    internal static X509Certificate2 LoadPem(string pem, string? password = null)
    {
        var isEncrypted = pem.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal);
        if (!pem.Contains("PRIVATE KEY-----", StringComparison.Ordinal) || (isEncrypted && password is null))
            return X509Certificate2.CreateFromPem(pem);

        var certificate = isEncrypted
            ? X509Certificate2.CreateFromEncryptedPem(pem, pem, password)
            : X509Certificate2.CreateFromPem(pem, pem);
        if (!OperatingSystem.IsWindows())
            return certificate;

        // On Windows, CreateFromPem yields an ephemeral key that SChannel (TLS) rejects.
        // Round-tripping through PKCS#12 gives the same kind of key as the PFX path.
        using (certificate)
        {
            return LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
        }
    }

    internal static X509Certificate2 LoadPkcs12(byte[] content, string? password)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12(content, password);
#else
        return new X509Certificate2(content, password);
#endif
    }
}
