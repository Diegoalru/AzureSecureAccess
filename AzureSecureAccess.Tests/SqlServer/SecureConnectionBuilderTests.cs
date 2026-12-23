using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Azure;
using Microsoft.Data.SqlClient;
using Moq;

namespace AzureSecureAccess.Tests.SqlServer;

public class SecureConnectionBuilderTests
{
#pragma warning disable CS0618
    [Fact]
    public void Build_ThrowsWhenCredentialMissing()
    {
        var builder = new SecureConnectionBuilder()
            .WithConnectionString("Server=localhost;Database=master;Trusted_Connection=True;");

        Assert.Throws<ArgumentNullException>(() => builder.Build());
    }

    [Fact]
    public void Build_ThrowsWhenConnectionStringMissing()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider());

        Assert.Throws<InvalidOperationException>(() => builder.Build());
    }

    [Fact]
    public void Build_ReturnsSqlConnection_WhenConnectionStringProvided()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionString("Server=localhost;Database=master;Trusted_Connection=True;");

        using var connection = builder.Build();

        Assert.IsType<SqlConnection>(connection);
        Assert.Equal("Server=localhost;Database=master;Trusted_Connection=True;", connection.ConnectionString);
    }
#pragma warning restore CS0618

    [Fact]
    public async Task BuildAsync_ReturnsSqlConnection_WhenConnectionStringProvided()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionString("Server=localhost;Database=master;Trusted_Connection=True;");

        await using var connection = await builder.BuildAsync();

        Assert.IsType<SqlConnection>(connection);
        Assert.Equal("Server=localhost;Database=master;Trusted_Connection=True;", connection.ConnectionString);
    }

#pragma warning disable CS0618
    [Fact]
    public void Build_ThrowsWhenKeyVaultResolutionRequired()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionStringFromKeyVault("myvault", "mysecret");

        var ex = Assert.Throws<InvalidOperationException>(() => builder.Build());
        Assert.Contains("BuildAsync()", ex.Message);
    }
#pragma warning restore CS0618

    [Fact]
    public async Task BuildAsync_ThrowsWhenConnectionStringAndKeyVaultMissing()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider());

        await Assert.ThrowsAsync<InvalidOperationException>(() => builder.BuildAsync());
    }

    [Fact]
    public async Task BuildAsync_ThrowsWhenCredentialMissing()
    {
        var builder = new SecureConnectionBuilder()
            .WithConnectionString("Server=localhost;Database=master;Trusted_Connection=True;");

        await Assert.ThrowsAsync<ArgumentNullException>(() => builder.BuildAsync());
    }

    [Fact]
    public async Task BuildAsync_WithCaching_ReusesSecretAcrossCalls()
    {
        var reader = CreateReader();
        var builder = CreateKeyVaultBuilder(reader).WithCaching();

        await using var first = await builder.BuildAsync();
        await using var second = await builder.BuildAsync();

        Assert.NotSame(first, second);
        Assert.Equal(KeyVaultConnectionString, second.ConnectionString);
        reader.Verify(r => r.GetSecretValueAsync("sql"), Times.Once);
    }

    [Fact]
    public async Task BuildAsync_WithCaching_ConcurrentCalls_ReadSecretOnce()
    {
        var reader = CreateReader();
        reader.Setup(r => r.GetSecretValueAsync("sql")).Returns(async () =>
        {
            await Task.Delay(50);
            return KeyVaultConnectionString;
        });
        var builder = CreateKeyVaultBuilder(reader).WithCaching();

        var connections = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(builder.BuildAsync)));

        Assert.All(connections, c => Assert.Equal(KeyVaultConnectionString, c.ConnectionString));
        reader.Verify(r => r.GetSecretValueAsync("sql"), Times.Once);
    }

    [Fact]
    public async Task BuildAsync_WithoutCaching_ReadsSecretEveryTime()
    {
        var reader = CreateReader();
        var builder = CreateKeyVaultBuilder(reader);

        await using var first = await builder.BuildAsync();
        await using var second = await builder.BuildAsync();

        reader.Verify(r => r.GetSecretValueAsync("sql"), Times.Exactly(2));
    }

    [Fact]
    public async Task BuildAsync_WithCaching_ChangingVaultDiscardsCachedSecret()
    {
        var vaults = new List<string>();
        var builder = new SecureConnectionBuilder
            {
                SecretReaderFactory = (vault, _, _) =>
                {
                    vaults.Add(vault);
                    var reader = new Mock<ISecretReader>();
                    reader.Setup(r => r.GetSecretValueAsync("sql")).ReturnsAsync($"Server={vault};");
                    return reader.Object;
                }
            }
            .WithCredential(new StubCredentialProvider())
            .WithCaching()
            .WithConnectionStringFromKeyVault("vault-a", "sql");
        await using var first = await builder.BuildAsync();

        builder.WithConnectionStringFromKeyVault("vault-b", "sql");
        await using var second = await builder.BuildAsync();

        Assert.Equal("vault-b", second.DataSource);
        Assert.Equal(["vault-a", "vault-b"], vaults);
    }

    [Fact]
    public async Task BuildAsync_WithCaching_DoesNotCacheFailures()
    {
        var reader = new Mock<ISecretReader>();
        reader.SetupSequence(r => r.GetSecretValueAsync("sql"))
            .ThrowsAsync(new KeyVaultSecretNotFoundException("sql", new RequestFailedException(404, "Not Found")))
            .ReturnsAsync(KeyVaultConnectionString);
        var builder = CreateKeyVaultBuilder(reader).WithCaching();

        await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() => builder.BuildAsync());
        await using var connection = await builder.BuildAsync();

        Assert.Equal(KeyVaultConnectionString, connection.ConnectionString);
    }

    private const string KeyVaultConnectionString = "Server=from-key-vault;Database=master;";

    private static Mock<ISecretReader> CreateReader()
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql")).ReturnsAsync(KeyVaultConnectionString);
        return reader;
    }

    private static SecureConnectionBuilder CreateKeyVaultBuilder(Mock<ISecretReader> reader) =>
        new SecureConnectionBuilder { SecretReaderFactory = (_, _, _) => reader.Object }
            .WithCredential(new StubCredentialProvider())
            .WithConnectionStringFromKeyVault("vault", "sql");

    private sealed class StubCredentialProvider : ICredentialProvider
    {
        public TokenCredential GetCredential()
        {
            return new StubTokenCredential();
        }
    }

    private sealed class StubTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            throw new NotSupportedException("Token acquisition is not used in unit tests.");
        }

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken)
        {
            return ValueTask.FromException<AccessToken>(
                new NotSupportedException("Token acquisition is not used in unit tests."));
        }
    }
}
