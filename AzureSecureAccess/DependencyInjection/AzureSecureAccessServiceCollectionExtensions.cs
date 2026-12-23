using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Resilience;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

// Conventional namespace, so the method shows up without an extra using.
namespace Microsoft.Extensions.DependencyInjection;

public static class AzureSecureAccessServiceCollectionExtensions
{
    /// <summary>
    ///     Registers <see cref="ISecretReader" />, <see cref="ISecretManager" /> and
    ///     <see cref="ICertificateProvider" /> as singletons for one Key Vault.
    /// </summary>
    /// <remarks>
    ///     Uses <see cref="DefaultCredentialProvider" /> unless an <see cref="ICredentialProvider" /> is registered.
    ///     <see cref="ISecretManager" /> always talks to Key Vault; its writes do not refresh the values cached
    ///     by <see cref="ISecretReader" />.
    /// </remarks>
    public static IServiceCollection AddAzureSecureAccess(
        this IServiceCollection services, Action<AzureSecureAccessOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<AzureSecureAccessOptions>()
            .Configure(configure)
            .Validate(o => string.IsNullOrWhiteSpace(o.KeyVaultName) != (o.VaultUri is null),
                "Configure KeyVaultName o VaultUri (solo uno de los dos).")
            .Validate(o => o.VaultUri is null || (o.VaultUri.IsAbsoluteUri && o.VaultUri.Scheme == Uri.UriSchemeHttps),
                "VaultUri debe ser una dirección https absoluta.")
            .Validate(o => o.SecretCacheDuration > TimeSpan.Zero, "SecretCacheDuration debe ser mayor que cero.")
            .ValidateOnStart();

        services.TryAddSingleton<ICredentialProvider, DefaultCredentialProvider>();
        services.TryAddSingleton<SharedCredential>();

        services.TryAddSingleton(sp => new KeyVaultSecretProvider(
            GetOptions(sp).ResolveVaultUri(),
            sp.GetRequiredService<SharedCredential>().Value,
            GetLogger<KeyVaultSecretProvider>(sp)));
        services.TryAddSingleton<ISecretManager>(sp => sp.GetRequiredService<KeyVaultSecretProvider>());
        services.TryAddSingleton<ISecretReader>(sp =>
        {
            var options = GetOptions(sp);
            var provider = sp.GetRequiredService<KeyVaultSecretProvider>();
            return options.EnableSecretCaching
                ? new CachedSecretProvider(provider, options.SecretCacheDuration, GetLogger<CachedSecretProvider>(sp))
                : provider;
        });

        services.TryAddSingleton<ICertificateProvider>(sp => new KeyVaultCertificateProvider(
            GetOptions(sp).ResolveVaultUri(),
            sp.GetRequiredService<SharedCredential>().Value,
            ResiliencePipelineProvider.GetKeyVaultPipeline(),
            GetLogger<KeyVaultCertificateProvider>(sp)));

        return services;
    }

    private static AzureSecureAccessOptions GetOptions(IServiceProvider services)
        => services.GetRequiredService<IOptions<AzureSecureAccessOptions>>().Value;

    private static ILogger<T> GetLogger<T>(IServiceProvider services)
        => services.GetService<ILogger<T>>() ?? NullLogger<T>.Instance;

    /// <summary>
    ///     One credential, and therefore one token cache, for every Key Vault client.
    /// </summary>
    private sealed class SharedCredential(ICredentialProvider provider)
    {
        public TokenCredential Value { get; } = provider.GetCredential();
    }
}
