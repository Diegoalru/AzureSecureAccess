using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Encryption;
using AzureSecureAccess.Providers;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess;

/// <summary>
///     Fluent builder to create a SQL connection with Always Encrypted via Azure Key Vault.
/// </summary>
public class SecureConnectionBuilder
{
    private TimeSpan? _cacheDuration;
    private string? _connectionString;
    private string? _connectionStringSecretName;
    private TokenCredential? _credential;
    private bool _enableCaching;
    private string? _keyVaultName;

    /// <summary>
    ///     Sets the Azure credential to use for Key Vault and Always Encrypted.
    /// </summary>
    public SecureConnectionBuilder WithCredential(ICredentialProvider provider)
    {
        _credential = provider.GetCredential();
        return this;
    }

    /// <summary>
    ///     Sets the SQL connection string directly.
    /// </summary>
    public SecureConnectionBuilder WithConnectionString(string connectionString)
    {
        _connectionString = connectionString;
        return this;
    }

    /// <summary>
    ///     Retrieves the SQL connection string from a Key Vault secret at build time.
    /// </summary>
    public SecureConnectionBuilder WithConnectionStringFromKeyVault(string keyVaultName, string secretName)
    {
        _keyVaultName = keyVaultName;
        _connectionStringSecretName = secretName;
        return this;
    }

    /// <summary>
    ///     Enables in-memory caching for Key Vault secret retrieval.
    /// </summary>
    public SecureConnectionBuilder WithCaching(TimeSpan? cacheDuration = null)
    {
        _enableCaching = true;
        _cacheDuration = cacheDuration;
        return this;
    }

    /// <summary>
    ///     Builds the <see cref="SqlConnection" /> registering the Always Encrypted provider.
    /// </summary>
    public SqlConnection Build()
    {
        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
            throw new InvalidOperationException(
                "Debe proporcionar una connection string directa (WithConnectionString) " +
                "o una referencia a Key Vault (WithConnectionStringFromKeyVault).");

        AzureEncryptionProvider.RegisterKeyVaultProvider(_credential);

        if (_connectionString is not null)
            return new SqlConnection(_connectionString);

        var resolvedConnectionString = ResolveConnectionStringFromKeyVault();
        return new SqlConnection(resolvedConnectionString);
    }

    /// <summary>
    ///     Asynchronous version of <see cref="Build" /> that supports resolving secrets from Key Vault.
    /// </summary>
    public async Task<SqlConnection> BuildAsync()
    {
        ArgumentNullException.ThrowIfNull(_credential);

        if (_connectionString is null && _connectionStringSecretName is null)
            throw new InvalidOperationException(
                "Debe proporcionar una connection string directa (WithConnectionString) " +
                "o una referencia a Key Vault (WithConnectionStringFromKeyVault).");

        AzureEncryptionProvider.RegisterKeyVaultProvider(_credential);

        if (_connectionString is not null)
            return new SqlConnection(_connectionString);

        var resolvedConnectionString = await ResolveConnectionStringFromKeyVaultAsync();
        return new SqlConnection(resolvedConnectionString);
    }

    private string ResolveConnectionStringFromKeyVault()
    {
        return ResolveConnectionStringFromKeyVaultAsync()
            .GetAwaiter()
            .GetResult();
    }

    private async Task<string> ResolveConnectionStringFromKeyVaultAsync()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(_keyVaultName);
        ArgumentException.ThrowIfNullOrWhiteSpace(_connectionStringSecretName);

        var baseProvider = new KeyVaultSecretProvider(_keyVaultName, _credential!);

        ISecretProvider provider = _enableCaching
            ? new CachedSecretProvider(baseProvider, _cacheDuration)
            : baseProvider;

        return await provider.GetSecretValueAsync(_connectionStringSecretName);
    }
}