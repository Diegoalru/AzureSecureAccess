namespace AzureSecureAccess.HealthChecks;

/// <summary>
///     Settings for <c>AddKeyVaultExpirationCheck</c>.
/// </summary>
public class KeyVaultExpirationOptions
{
    /// <summary>
    ///     Secrets to check. Those without an expiration date always pass.
    /// </summary>
    public IList<string> SecretNames { get; } = [];

    /// <summary>
    ///     Certificates to check.
    /// </summary>
    public IList<string> CertificateNames { get; } = [];

    /// <summary>
    ///     How long before the expiration date to warn. 30 days by default.
    /// </summary>
    public TimeSpan WarningPeriod { get; set; } = TimeSpan.FromDays(30);

    /// <summary>
    ///     Vault name in the public Azure cloud. Without it or <see cref="VaultUri" />, the vault set with
    ///     <c>AddAzureSecureAccess</c> is used.
    /// </summary>
    public string? KeyVaultName { get; set; }

    /// <summary>
    ///     Full vault address, e.g. for sovereign clouds.
    /// </summary>
    public Uri? VaultUri { get; set; }

    internal Uri? ResolveVaultUri()
        => VaultUri ?? (string.IsNullOrWhiteSpace(KeyVaultName) ? null : new Uri($"https://{KeyVaultName}.vault.azure.net/"));
}
