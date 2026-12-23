using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

// Conventional namespace, so the methods show up without an extra using.
namespace Microsoft.Extensions.DependencyInjection;

public static class SecureSqlConnectionServiceCollectionExtensions
{
    /// <summary>
    ///     Registers an <see cref="ISecureSqlConnectionFactory" /> as a singleton.
    /// </summary>
    /// <remarks>
    ///     Call <c>AddAzureSecureAccess</c> too when the connection string is stored in Key Vault.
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
            .ValidateOnStart();

        services.TryAddSingleton<ICredentialProvider, DefaultCredentialProvider>();
        services.TryAddSingleton<SharedCredential>();
        // Replaceable in tests.
        services.TryAddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(
            _ => credential => new SqlColumnEncryptionAzureKeyVaultProvider(credential));
    }

    private static ISecureSqlConnectionFactory CreateFactory(IServiceProvider services, string name)
    {
        var options = services.GetRequiredService<IOptionsMonitor<SecureSqlConnectionOptions>>().Get(name);
        var secretReader = services.GetService<ISecretReader>();
        if (secretReader is null && !string.IsNullOrWhiteSpace(options.ConnectionStringSecretName))
            throw new InvalidOperationException(
                "ConnectionStringSecretName needs a Key Vault. Call AddAzureSecureAccess to set it.");

        var credential = options.AlwaysEncryptedCredential?.GetCredential() ?? services.GetRequiredService<SharedCredential>().Value;
        var createProvider = services.GetRequiredService<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>();
        return new SecureSqlConnectionFactory(options, secretReader, new EncryptedConnectionFactory(createProvider(credential)),
            services.GetService<ILogger<SecureSqlConnectionFactory>>() ?? NullLogger<SecureSqlConnectionFactory>.Instance);
    }
}
