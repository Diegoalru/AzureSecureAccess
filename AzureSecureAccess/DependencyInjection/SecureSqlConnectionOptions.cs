using AzureSecureAccess.Authentication;

namespace AzureSecureAccess.DependencyInjection;

/// <summary>
///     Settings for <c>AddSecureSqlConnection</c>. Set either <see cref="ConnectionString" /> or
///     <see cref="ConnectionStringSecretName" />.
/// </summary>
public class SecureSqlConnectionOptions
{
    /// <summary>
    ///     Name of the secret that holds the connection string. It is read from the vault set with
    ///     <c>AddAzureSecureAccess</c>, unless <see cref="KeyVaultName" /> or <see cref="VaultUri" /> is set.
    /// </summary>
    public string? ConnectionStringSecretName { get; set; }

    /// <summary>
    ///     Name of the vault that holds <see cref="ConnectionStringSecretName" />, in the public Azure cloud.
    /// </summary>
    public string? KeyVaultName { get; set; }

    /// <summary>
    ///     Full address of the vault that holds <see cref="ConnectionStringSecretName" />, e.g. for sovereign clouds.
    /// </summary>
    public Uri? VaultUri { get; set; }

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

    /// <summary>
    ///     Vaults whose master keys can be used: names in the public Azure cloud, or https addresses. When empty, any vault.
    /// </summary>
    /// <remarks>
    ///     SQL Server says where the master key is. With this list, a compromised server cannot make the application use the
    ///     key of someone else. It does not limit <see cref="KeyVaultName" /> or <see cref="VaultUri" />.
    /// </remarks>
    public IList<string> TrustedKeyVaults { get; } = [];

    /// <summary>
    ///     Columns that must be encrypted, e.g. <c>Patients.Diagnosis</c> or <c>dbo.Patients.Diagnosis</c>.
    ///     <c>DiagnoseAsync</c> fails if the database stores one of them without encryption.
    /// </summary>
    public IList<string> EncryptedColumns { get; } = [];

    /// <summary>
    ///     Whether to sign in to Azure, open a connection and read the encryption keys while the application starts, so the
    ///     first request does not wait for it. Disabled by default.
    /// </summary>
    /// <remarks>
    ///     Needs a host, e.g. ASP.NET Core. The application waits up to 30 seconds and then starts anyway: if something
    ///     failed, it goes to the log.
    /// </remarks>
    public bool WarmUpOnStart { get; set; }

    internal Uri? ResolveVaultUri()
        => VaultUri ?? (string.IsNullOrWhiteSpace(KeyVaultName) ? null : new Uri($"https://{KeyVaultName}.vault.azure.net/"));
}
