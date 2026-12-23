using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;

namespace AzureSecureAccess.Tests.DependencyInjection;

public class AddSecureSqlConnectionTests
{
    private static readonly ServiceProviderOptions Strict = new() { ValidateOnBuild = true, ValidateScopes = true };

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task EmptyConnectionString_DoesNotHideTheSecret(string connectionString)
    {
        await using var services = new ServiceCollection()
            .AddSingleton(CreateReader("Server=from-vault;"))
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = connectionString;
                o.ConnectionStringSecretName = "sql";
            })
            .BuildServiceProvider(Strict);

        await using var connection = await services.GetRequiredService<ISecureSqlConnectionFactory>().CreateAsync();

        Assert.Equal("from-vault", connection.DataSource);
    }

    [Fact]
    public async Task EachConnection_CanUseItsOwnVault()
    {
        var created = new List<Uri>();
        await using var services = new ServiceCollection()
            .AddSingleton(new VaultSecretReaders(uri =>
            {
                created.Add(uri);
                return CreateReader($"Server={uri.Host};");
            }))
            .AddSingleton(CreateReader("Server=shared;"))
            .AddSecureSqlConnection(o => o.ConnectionStringSecretName = "sql")
            .AddSecureSqlConnection("a", o => { o.ConnectionStringSecretName = "sql"; o.KeyVaultName = "one"; })
            .AddSecureSqlConnection("b", o => { o.ConnectionStringSecretName = "sql"; o.VaultUri = new Uri("https://one.vault.azure.net"); })
            .AddSecureSqlConnection("c", o => { o.ConnectionStringSecretName = "sql"; o.VaultUri = new Uri("https://two.vault.azure.cn"); })
            .BuildServiceProvider(Strict);

        var sources = new List<string>();
        foreach (var name in new[] { null, "a", "b", "c" })
        {
            var factory = name is null
                ? services.GetRequiredService<ISecureSqlConnectionFactory>()
                : services.GetRequiredKeyedService<ISecureSqlConnectionFactory>(name);
            await using var connection = await factory.CreateAsync();
            sources.Add(connection.DataSource);
        }

        Assert.Equal(["shared", "one.vault.azure.net", "one.vault.azure.net", "two.vault.azure.cn"], sources);
        Assert.Equal(2, created.Count); // "a" and "b" share the cache of their vault.
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void OwnVault_WorksWithoutAddAzureSecureAccess_AndFollowsItsCacheSettings(bool enableCaching)
    {
        var collection = new ServiceCollection()
            .AddSingleton(CreateCredentialProvider())
            .AddSecureSqlConnection(o => { o.ConnectionStringSecretName = "sql"; o.KeyVaultName = "own"; });
        if (!enableCaching)
            collection.AddAzureSecureAccess(o => { o.KeyVaultName = "shared"; o.EnableSecretCaching = false; });
        using var services = collection.BuildServiceProvider(Strict);

        services.GetRequiredService<ISecureSqlConnectionFactory>();
        var reader = services.GetRequiredService<VaultSecretReaders>().Get(new Uri("https://own.vault.azure.net/"));

        Assert.Equal(enableCaching, reader is CachedSecretProvider);
        if (!enableCaching)
            Assert.Equal("own.vault.azure.net", Assert.IsType<KeyVaultSecretProvider>(reader).VaultUri!.Host);
    }

    [Theory]
    [InlineData("sql", "one", "https://two.vault.azure.net")]
    [InlineData("sql", null, "http://two.vault.azure.net")]
    [InlineData(null, "one", null)]
    public void InvalidVault_FailsWithValidationError(string? secretName, string? vaultName, string? vaultUri)
    {
        using var services = new ServiceCollection()
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = secretName is null ? "Server=a;" : null;
                o.ConnectionStringSecretName = secretName;
                o.KeyVaultName = vaultName;
                o.VaultUri = vaultUri is null ? null : new Uri(vaultUri);
            })
            .BuildServiceProvider(Strict);

        Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<ISecureSqlConnectionFactory>());
    }

    [Fact]
    public async Task ReadsConnectionStringFromKeyVault_AndEnablesAlwaysEncrypted()
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync("Server=from-vault;");
        await using var services = new ServiceCollection()
            .AddSingleton(reader.Object)
            .AddAzureSecureAccess(o => o.KeyVaultName = "vault")
            .AddSecureSqlConnection(o => o.ConnectionStringSecretName = "sql")
            .BuildServiceProvider(Strict);

        var factory = services.GetRequiredService<ISecureSqlConnectionFactory>();
        await using var connection = await factory.CreateAsync();

        Assert.Same(factory, services.GetRequiredService<ISecureSqlConnectionFactory>());
        var settings = new SqlConnectionStringBuilder(connection.ConnectionString);
        Assert.Equal("from-vault", settings.DataSource);
        Assert.Equal(SqlConnectionColumnEncryptionSetting.Enabled, settings.ColumnEncryptionSetting);
    }

    [Fact]
    public async Task WithAlwaysEncryptedOff_LeavesTheConnectionStringAlone()
    {
        await using var services = new ServiceCollection()
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = "Server=direct;";
                o.EnableAlwaysEncrypted = false;
            })
            .BuildServiceProvider(Strict);

        await using var connection = await services.GetRequiredService<ISecureSqlConnectionFactory>().CreateAsync();

        Assert.Equal("Server=direct;", connection.ConnectionString);
    }

    [Fact]
    public void EachConnection_UsesItsOwnCredential_OrTheRegisteredOne()
    {
        var shared = CreateCredentialProvider();
        var own = CreateCredentialProvider();
        var used = new List<TokenCredential>();
        using var services = new ServiceCollection()
            .AddSingleton(shared)
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(credential =>
            {
                used.Add(credential);
                return Mock.Of<SqlColumnEncryptionKeyStoreProvider>();
            })
            .AddSecureSqlConnection("a", o => o.ConnectionString = "Server=a;")
            .AddSecureSqlConnection("b", o =>
            {
                o.ConnectionString = "Server=b;";
                o.AlwaysEncryptedCredential = own;
            })
            .BuildServiceProvider(Strict);

        services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("a");
        services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("b");

        Assert.Equal([shared.GetCredential(), own.GetCredential()], used);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("Server=a;", "sql")]
    public void InvalidOptions_FailWithValidationError(string? connectionString, string? secretName)
    {
        using var services = new ServiceCollection()
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = connectionString;
                o.ConnectionStringSecretName = secretName;
            })
            .BuildServiceProvider(Strict);

        Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<ISecureSqlConnectionFactory>());
    }

    [Fact]
    public void SecretNameWithoutKeyVault_FailsWithClearError()
    {
        using var services = new ServiceCollection()
            .AddSecureSqlConnection(o => o.ConnectionStringSecretName = "sql")
            .BuildServiceProvider(Strict);

        var ex = Assert.Throws<InvalidOperationException>(() => services.GetRequiredService<ISecureSqlConnectionFactory>());
        Assert.Contains("AddAzureSecureAccess", ex.Message);
    }

    private static ISecretReader CreateReader(string connectionString)
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync(connectionString);
        return reader.Object;
    }

    private static ICredentialProvider CreateCredentialProvider()
    {
        var credential = Mock.Of<TokenCredential>();
        return Mock.Of<ICredentialProvider>(p => p.GetCredential() == credential);
    }
}
