using Azure.Core;
using AzureSecureAccess.Authentication;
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

    private static ICredentialProvider CreateCredentialProvider()
    {
        var credential = Mock.Of<TokenCredential>();
        return Mock.Of<ICredentialProvider>(p => p.GetCredential() == credential);
    }
}
