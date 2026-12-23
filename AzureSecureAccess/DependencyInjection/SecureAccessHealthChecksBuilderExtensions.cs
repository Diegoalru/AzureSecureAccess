using AzureSecureAccess.Authentication;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.HealthChecks;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

// Conventional namespace, so the methods show up without an extra using.
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
///     Health checks for the connections and the vaults of the application.
/// </summary>
public static class SecureAccessHealthChecksBuilderExtensions
{
    /// <summary>
    ///     Checks that a connection registered with <c>AddSecureSqlConnection</c> opens and answers a query.
    /// </summary>
    /// <remarks>
    ///     It does not check the encryption keys, which would call Key Vault every time. Use <c>DiagnoseAsync</c> for that.
    /// </remarks>
    /// <param name="builder">Result of <c>AddHealthChecks</c>.</param>
    /// <param name="connectionName">Name given to <c>AddSecureSqlConnection</c>, if any.</param>
    /// <param name="name">Name of the check. By default, the one of the connection, or <c>sql-server</c>.</param>
    /// <param name="failureStatus">Status when it fails. <see cref="HealthStatus.Unhealthy" /> by default.</param>
    /// <param name="tags">Tags to filter checks.</param>
    /// <param name="timeout">Longest time it can take. By default, only the timeouts of the connection apply.</param>
    public static IHealthChecksBuilder AddSecureSqlConnectionCheck(this IHealthChecksBuilder builder,
        string? connectionName = null, string? name = null, HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.Add(new HealthCheckRegistration(name ?? connectionName ?? "sql-server",
            services => new SecureSqlConnectionHealthCheck(services, connectionName), failureStatus, tags, timeout));
    }

    /// <summary>
    ///     Warns, as <see cref="HealthStatus.Degraded" />, when a secret or a certificate is about to expire.
    /// </summary>
    /// <remarks>
    ///     Each date is read from Key Vault once an hour at most, with the registered <see cref="ICredentialProvider" />.
    ///     It needs the same permission as reading the secret or the certificate, whose values are neither kept nor logged.
    /// </remarks>
    /// <param name="builder">Result of <c>AddHealthChecks</c>.</param>
    /// <param name="configure">What to check, and where.</param>
    /// <param name="name">Name of the check. To check several vaults, give each one its own.</param>
    /// <param name="failureStatus">
    ///     Status when something already expired or cannot be read. <see cref="HealthStatus.Degraded" /> by default, so a
    ///     date or a Key Vault outage alone does not take the application down.
    /// </param>
    /// <param name="tags">Tags to filter checks.</param>
    /// <param name="timeout">Longest time it can take.</param>
    public static IHealthChecksBuilder AddKeyVaultExpirationCheck(this IHealthChecksBuilder builder,
        Action<KeyVaultExpirationOptions> configure, string name = "key-vault-expiration",
        HealthStatus failureStatus = HealthStatus.Degraded, IEnumerable<string>? tags = null, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        ArgumentException.ThrowIfNullOrEmpty(name);

        builder.Services.AddOptions<KeyVaultExpirationOptions>(name)
            .Configure(configure)
            .Validate(o => o.SecretNames.Concat(o.CertificateNames).Any(), "Set SecretNames or CertificateNames.")
            .Validate(o => !o.SecretNames.Concat(o.CertificateNames).Any(string.IsNullOrWhiteSpace),
                "SecretNames and CertificateNames cannot have empty names.")
            .Validate(o => o.WarningPeriod >= TimeSpan.Zero, "WarningPeriod cannot be negative.")
            .Validate(o => string.IsNullOrWhiteSpace(o.KeyVaultName) || o.VaultUri is null,
                "Set either KeyVaultName or VaultUri, not both.")
            .Validate(o => o.VaultUri is null || (o.VaultUri.IsAbsoluteUri && o.VaultUri.Scheme == Uri.UriSchemeHttps),
                "VaultUri must be an absolute https address.")
            .Validate<IOptions<AzureSecureAccessOptions>>((o, shared) => GetVaultUri(o, shared) is not null,
                "Set KeyVaultName or VaultUri, or call AddAzureSecureAccess.")
            .ValidateOnStart();

        builder.Services.TryAddSingleton<ICredentialProvider, DefaultCredentialProvider>();
        builder.Services.TryAddSingleton<SharedCredential>();
        // A singleton, because it remembers the dates.
        builder.Services.TryAddKeyedSingleton(name, (services, _) => CreateExpirationCheck(services, name));
        return builder.Add(new HealthCheckRegistration(name,
            services => services.GetRequiredKeyedService<KeyVaultExpirationHealthCheck>(name), failureStatus, tags, timeout));
    }

    private static KeyVaultExpirationHealthCheck CreateExpirationCheck(IServiceProvider services, string name)
    {
        var options = services.GetRequiredService<IOptionsMonitor<KeyVaultExpirationOptions>>().Get(name);
        var vaultUri = GetVaultUri(options, services.GetRequiredService<IOptions<AzureSecureAccessOptions>>())!;
        var credential = services.GetRequiredService<SharedCredential>().Value;
        var secrets = new KeyVaultSecretProvider(vaultUri, credential, services.GetService<ILogger<KeyVaultSecretProvider>>());
        var certificates = new KeyVaultCertificateProvider(vaultUri, credential,
            services.GetService<ILogger<KeyVaultCertificateProvider>>());
        return new KeyVaultExpirationHealthCheck(options, secrets.GetExpirationAsync, certificates.GetExpirationAsync,
            services.GetService<TimeProvider>() ?? TimeProvider.System);
    }

    private static Uri? GetVaultUri(KeyVaultExpirationOptions options, IOptions<AzureSecureAccessOptions> shared)
    {
        if (options.ResolveVaultUri() is { } own)
            return own;

        // Without AddAzureSecureAccess, neither is set.
        var defaults = shared.Value;
        return string.IsNullOrWhiteSpace(defaults.KeyVaultName) && defaults.VaultUri is null ? null : defaults.ResolveVaultUri();
    }
}
