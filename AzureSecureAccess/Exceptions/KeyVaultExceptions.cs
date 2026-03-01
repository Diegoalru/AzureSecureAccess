using System;
using Azure;

namespace AzureSecureAccess.Exceptions;

/// <summary>
///     Base exception for Key Vault operations.
/// </summary>
public class KeyVaultException(string message, Exception? innerException = null) : Exception(message, innerException)
{
    /// <summary>
    ///     Returns true if the exception represents a fatal error (non-transient).
    /// </summary>
    public virtual bool IsFatal => true;
}

/// <summary>
///     Thrown when a secret is not found in Key Vault (404).
/// </summary>
public class KeyVaultSecretNotFoundException(string secretName, RequestFailedException innerException)
    : KeyVaultException($"El secreto '{secretName}' no se encontró en el Key Vault.", innerException)
{
    public string SecretName { get; } = secretName;
}

/// <summary>
///     Thrown when a certificate is not found in Key Vault (404).
/// </summary>
public class KeyVaultCertificateNotFoundException(string certificateName, RequestFailedException innerException)
    : KeyVaultException($"El certificado '{certificateName}' no se encontró en el Key Vault.", innerException)
{
    public string CertificateName { get; } = certificateName;
}

/// <summary>
///     Thrown when access to a Key Vault resource is denied (403).
/// </summary>
public class KeyVaultAccessDeniedException(string message, RequestFailedException innerException)
    : KeyVaultException(message, innerException);

/// <summary>
///     Thrown when a Key Vault operation fails for other reasons (e.g. 401).
/// </summary>
public class KeyVaultOperationException(string message, RequestFailedException innerException)
    : KeyVaultException(message, innerException);
