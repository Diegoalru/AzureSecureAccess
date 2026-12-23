using AzureSecureAccess.Authentication;

namespace AzureSecureAccess.DependencyInjection;

/// <summary>
///     Settings for <c>AddSecureSqlConnection</c>. Set either <see cref="ConnectionString" /> or
///     <see cref="ConnectionStringSecretName" />.
/// </summary>
public class SecureSqlConnectionOptions
{
    /// <summary>
    ///     Name of the secret that holds the connection string, in the vault set with <c>AddAzureSecureAccess</c>.
    /// </summary>
    public string? ConnectionStringSecretName { get; set; }

    /// <summary>
    ///     The connection string itself, for when it holds no secret.
    /// </summary>
    public string? ConnectionString { get; set; }

    /// <summary>
    ///     Whether to turn on Always Encrypted. When false, the connection string decides. Enabled by default.
    /// </summary>
    public bool EnableAlwaysEncrypted { get; set; } = true;

    /// <summary>
    ///     Identity that unwraps the column encryption keys of this connection. Defaults to the one registered in the
    ///     container. The connection string is always read with the latter.
    /// </summary>
    public ICredentialProvider? AlwaysEncryptedCredential { get; set; }
}
