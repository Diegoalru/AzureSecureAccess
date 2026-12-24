namespace AzureSecureAccess.DependencyInjection;

/// <summary>
///     Settings for <c>AddAzureSecureAccess</c>. Set either <see cref="KeyVaultName" /> or <see cref="VaultUri" />.
/// </summary>
public class AzureSecureAccessOptions
{
    /// <summary>
    ///     Vault name in the public Azure cloud, e.g. <c>my-keyvault</c>.
    /// </summary>
    public string? KeyVaultName { get; set; }

    /// <summary>
    ///     Full vault address, e.g. for sovereign clouds.
    /// </summary>
    public Uri? VaultUri { get; set; }

    /// <summary>
    ///     Whether <c>ISecretReader</c> caches secrets in memory. Enabled by default.
    /// </summary>
    public bool EnableSecretCaching { get; set; } = true;

    /// <summary>
    ///     How long a secret stays cached. A rotated secret may be served stale for this long.
    /// </summary>
    public TimeSpan SecretCacheDuration { get; set; } = TimeSpan.FromMinutes(45);

    /// <summary>
    ///     How much longer an expired secret can be used while Key Vault does not answer. Zero by default: never.
    /// </summary>
    /// <remarks>
    ///     It keeps the application working during an outage, but a rotated secret may be used for this much longer. It does
    ///     not apply when Key Vault answers that access was denied or that the secret does not exist.
    /// </remarks>
    public TimeSpan SecretCacheOutageDuration { get; set; }

    internal Uri ResolveVaultUri() => VaultUri ?? new Uri($"https://{KeyVaultName}.vault.azure.net/");
}
