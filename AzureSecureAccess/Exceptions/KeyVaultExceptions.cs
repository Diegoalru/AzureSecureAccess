using System;
using Azure;

namespace AzureSecureAccess.Exceptions;

/// <summary>
///     Base exception for Key Vault operations.
/// </summary>
public class KeyVaultException : Exception
{
    public KeyVaultException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }

    /// <summary>
    ///     Returns true if the exception represents a fatal error (non-transient).
    /// </summary>
    public virtual bool IsFatal => true;
}

/// <summary>
///     Thrown when a secret is not found in Key Vault (404).
/// </summary>
public class KeyVaultSecretNotFoundException : KeyVaultException
{
    public string SecretName { get; }

    public KeyVaultSecretNotFoundException(string secretName, RequestFailedException innerException)
        : base($"El secreto '{secretName}' no se encontró en el Key Vault.", innerException)
    {
        SecretName = secretName;
    }
}

/// <summary>
///     Thrown when access to a Key Vault resource is denied (403).
/// </summary>
public class KeyVaultAccessDeniedException : KeyVaultException
{
    public KeyVaultAccessDeniedException(string message, RequestFailedException innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
///     Thrown when a Key Vault operation fails for other reasons (e.g. 401).
/// </summary>
public class KeyVaultOperationException : KeyVaultException
{
    public KeyVaultOperationException(string message, RequestFailedException innerException)
        : base(message, innerException)
    {
    }
}
