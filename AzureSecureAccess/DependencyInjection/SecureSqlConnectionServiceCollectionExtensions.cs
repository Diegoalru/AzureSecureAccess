using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

// Conventional namespace, so the methods show up without an extra using.
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
///     Registers SQL Server connections with Always Encrypted.
/// </summary>
public static class SecureSqlConnectionServiceCollectionExtensions
{
    /// <summary>
    ///     Registers an <see cref="ISecureSqlConnectionFactory" /> as a singleton.
    /// </summary>
    /// <remarks>
    ///     When the connection string is stored in Key Vault, set its vault here or with <c>AddAzureSecureAccess</c>.
    /// </remarks>
    public static IServiceCollection AddSecureSqlConnection(
        this IServiceCollection services, Action<SecureSqlConnectionOptions> configure)
    {
        AddCore(services, Options.Options.DefaultName, configure);
        services.TryAddSingleton(sp => CreateFactory(sp, Options.Options.DefaultName));
        return services;
    }

    /// <summary>
    ///     Registers a keyed <see cref="ISecureSqlConnectionFactory" />, for applications with several databases. Get it
    ///     with <c>[FromKeyedServices(name)]</c>.
    /// </summary>
    public static IServiceCollection AddSecureSqlConnection(
        this IServiceCollection services, string name, Action<SecureSqlConnectionOptions> configure)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        AddCore(services, name, configure);
        services.TryAddKeyedSingleton(name, (sp, _) => CreateFactory(sp, name));
        return services;
    }

    private static void AddCore(IServiceCollection services, string name, Action<SecureSqlConnectionOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<SecureSqlConnectionOptions>(name)
            .Configure(configure)
            .Validate(o => string.IsNullOrWhiteSpace(o.ConnectionString) != string.IsNullOrWhiteSpace(o.ConnectionStringSecretName),
                "Set either ConnectionString or ConnectionStringSecretName, not both.")
            .Validate(o => string.IsNullOrWhiteSpace(o.KeyVaultName) || o.VaultUri is null,
                "Set either KeyVaultName or VaultUri, not both.")
            .Validate(o => o.VaultUri is null || (o.VaultUri.IsAbsoluteUri && o.VaultUri.Scheme == Uri.UriSchemeHttps),
                "VaultUri must be an absolute https address.")
            .Validate(o => o.ResolveVaultUri() is null || !string.IsNullOrWhiteSpace(o.ConnectionStringSecretName),
                "KeyVaultName and VaultUri need ConnectionStringSecretName.")
            .Validate(o => o.TrustedKeyVaults.All(TrustedKeyStoreProvider.IsValidVault),
                "TrustedKeyVaults must hold names of vaults or https addresses.")
            .Validate(o => o.EncryptedColumns.All(ColumnKeys.IsValidColumn),
                "EncryptedColumns must hold names like 'Table.Column' or 'schema.Table.Column'.")
            .ValidateOnStart();

        services.TryAddSingleton<ICredentialProvider, DefaultCredentialProvider>();
        services.TryAddSingleton<SharedCredential>();
        services.TryAddSingleton(sp => new VaultSecretReaders(vaultUri => CreateSecretReader(sp, vaultUri)));
        services.AddSingleton(new SecureSqlRegistration(name));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, SecureSqlWarmUpService>());
        // Replaceable in tests.
        services.TryAddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(
            _ => credential => new SqlColumnEncryptionAzureKeyVaultProvider(credential));
    }

    private static ISecureSqlConnectionFactory CreateFactory(IServiceProvider services, string name)
    {
        var options = services.GetRequiredService<IOptionsMonitor<SecureSqlConnectionOptions>>().Get(name);
        var secretReader = options.ResolveVaultUri() is { } vaultUri
            ? services.GetRequiredService<VaultSecretReaders>().Get(vaultUri)
            : services.GetService<ISecretReader>();
        if (secretReader is null && !string.IsNullOrWhiteSpace(options.ConnectionStringSecretName))
            throw new InvalidOperationException(
                "ConnectionStringSecretName needs a Key Vault. Set KeyVaultName or call AddAzureSecureAccess.");

        var credential = options.AlwaysEncryptedCredential?.GetCredential() ?? services.GetRequiredService<SharedCredential>().Value;
        var createProvider = services.GetRequiredService<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>();
        return new SecureSqlConnectionFactory(options, secretReader,
            () => TrustedKeyStoreProvider.Wrap(createProvider(credential), options.TrustedKeyVaults),
            services.GetService<ILogger<SecureSqlConnectionFactory>>() ?? NullLogger<SecureSqlConnectionFactory>.Instance);
    }

    private static ISecretReader CreateSecretReader(IServiceProvider services, Uri vaultUri)
    {
        // Defaults when AddAzureSecureAccess was not called.
        var options = services.GetRequiredService<IOptions<AzureSecureAccessOptions>>().Value;
        var provider = new KeyVaultSecretProvider(vaultUri, services.GetRequiredService<SharedCredential>().Value,
            services.GetService<ILogger<KeyVaultSecretProvider>>());
        return options.EnableSecretCaching
            ? new CachedSecretProvider(provider, options.SecretCacheDuration, services.GetService<ILogger<CachedSecretProvider>>())
            {
                OutageDuration = options.SecretCacheOutageDuration
            }
            : provider;
    }
}
