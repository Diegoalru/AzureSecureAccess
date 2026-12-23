using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Azure;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Moq;

namespace AzureSecureAccess.Tests.SqlServer;

public class SecureConnectionBuilderTests
{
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

    [Fact]
    public void Build_ThrowsWhenKeyVaultResolutionRequired()
    {
        var builder = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionStringFromKeyVault("myvault", "mysecret");

        var ex = Assert.Throws<InvalidOperationException>(() => builder.Build());
        Assert.Contains("BuildAsync()", ex.Message);
    }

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
        reader.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task BuildAsync_WithCaching_ConcurrentCalls_ReadSecretOnce()
    {
        var reader = CreateReader();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).Returns(async () =>
        {
            await Task.Delay(50);
            return KeyVaultConnectionString;
        });
        var builder = CreateKeyVaultBuilder(reader).WithCaching();

        var connections = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => builder.BuildAsync())));

        Assert.All(connections, c => Assert.Equal(KeyVaultConnectionString, c.ConnectionString));
        reader.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task BuildAsync_WithoutCaching_ReadsSecretEveryTime()
    {
        var reader = CreateReader();
        var builder = CreateKeyVaultBuilder(reader);

        await using var first = await builder.BuildAsync();
        await using var second = await builder.BuildAsync();

        reader.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task BuildAsync_WithCaching_ChangingVaultDiscardsCachedSecret()
    {
        var vaults = new List<string>();
        var builder = new SecureConnectionBuilder
            {
                SecretReaderFactory = (vault, _, _) =>
                {
                    vaults.Add(vault.Host);
                    var reader = new Mock<ISecretReader>();
                    reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync($"Server={vault.Host};");
                    return reader.Object;
                }
            }
            .WithCredential(new StubCredentialProvider())
            .WithCaching()
            .WithConnectionStringFromKeyVault("vault-a", "sql");
        await using var first = await builder.BuildAsync();

        builder.WithConnectionStringFromKeyVault("vault-b", "sql");
        await using var second = await builder.BuildAsync();

        Assert.Equal("vault-b.vault.azure.net", second.DataSource);
        Assert.Equal(["vault-a.vault.azure.net", "vault-b.vault.azure.net"], vaults);
    }

    [Fact]
    public async Task BuildAsync_WithCaching_DoesNotCacheFailures()
    {
        var reader = new Mock<ISecretReader>();
        reader.SetupSequence(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()))
            .ThrowsAsync(new KeyVaultSecretNotFoundException("sql", new RequestFailedException(404, "Not Found")))
            .ReturnsAsync(KeyVaultConnectionString);
        var builder = CreateKeyVaultBuilder(reader).WithCaching();

        await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() => builder.BuildAsync());
        await using var connection = await builder.BuildAsync();

        Assert.Equal(KeyVaultConnectionString, connection.ConnectionString);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DirectConnectionString_WinsOverKeyVault_AndIsLogged(bool async)
    {
        var logger = new Mock<ILogger>();
        var loggerFactory = new Mock<ILoggerFactory>();
        loggerFactory.Setup(f => f.CreateLogger(It.IsAny<string>())).Returns(logger.Object);
        var reader = CreateReader();
        var builder = CreateKeyVaultBuilder(reader).WithConnectionString("Server=direct;").WithLoggerFactory(loggerFactory.Object);

        await using var connection = async ? await builder.BuildAsync() : builder.Build();

        Assert.Equal("direct", connection.DataSource);
        reader.VerifyNoOtherCalls();
        logger.Verify(l => l.Log(LogLevel.Warning, It.IsAny<EventId>(),
            It.Is<It.IsAnyType>((v, _) => v!.ToString()!.Contains("'sql'")), It.IsAny<Exception>(),
            It.IsAny<Func<It.IsAnyType, Exception?, string>>()), Times.Once);
    }

    [Fact]
    public async Task BuildAsync_WithVaultUri_ReadsFromThatAddress()
    {
        Uri? used = null;
        var vaultUri = new Uri("https://vault.vault.azure.cn/");
        var builder = new SecureConnectionBuilder
            {
                SecretReaderFactory = (vault, _, _) =>
                {
                    used = vault;
                    return CreateReader().Object;
                }
            }
            .WithCredential(new StubCredentialProvider())
            .WithConnectionStringFromKeyVault(vaultUri, "sql");

        await using var connection = await builder.BuildAsync();

        Assert.Equal(vaultUri, used);
        Assert.Equal(KeyVaultConnectionString, connection.ConnectionString);
    }

    [Theory]
    [InlineData("http://vault.vault.azure.net/")]
    [InlineData("/vault")]
    public void WithVaultUri_RequiresAnAbsoluteHttpsAddress(string address)
        => Assert.Throws<ArgumentException>(() => new SecureConnectionBuilder()
            .WithConnectionStringFromKeyVault(new Uri(address, UriKind.RelativeOrAbsolute), "sql"));

    [Fact]
    public async Task InvalidConnectionStringInKeyVault_NamesTheSecretWithoutRevealingIt()
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync("Server=a;p4ssw0rd=1;");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => CreateKeyVaultBuilder(reader).BuildAsync());

        Assert.Contains("'sql'", ex.Message);
        Assert.DoesNotContain("p4ssw0rd", ex.ToString());
    }

    [Fact]
    public void BlockingOnAsync_WithASynchronizationContext_DoesNotDeadlock()
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).Returns(async () =>
        {
            await Task.Delay(20).ConfigureAwait(false);
            return KeyVaultConnectionString;
        });
        var builder = CreateKeyVaultBuilder(reader).WithCaching();
        var finished = false;
        var thread = new Thread(() =>
        {
            // Like the UI thread of a desktop app: continuations wait for a thread that is blocked.
            SynchronizationContext.SetSynchronizationContext(new BlockedContext());
            finished = builder.BuildAsync().Wait(TimeSpan.FromSeconds(10));
        });

        thread.Start();
        thread.Join();

        Assert.True(finished);
    }

    private sealed class BlockedContext : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state)
        {
        }
    }

    [Fact]
    public async Task BuildAsync_WithEmptyVaultName_Throws()
        => await Assert.ThrowsAsync<ArgumentException>(() => new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionStringFromKeyVault("", "sql")
            .BuildAsync());

    [Theory]
    [InlineData(SqlAuthenticationMethod.ActiveDirectoryDefault)]
    [InlineData(SqlAuthenticationMethod.ActiveDirectoryManagedIdentity)]
    [InlineData(SqlAuthenticationMethod.ActiveDirectoryServicePrincipal)]
    public void EntraIdAuthentication_WorksWithoutInstallingAnotherPackage(SqlAuthenticationMethod method)
        => Assert.NotNull(SqlAuthenticationProvider.GetProvider(method));

    [Fact]
    public void WithAlwaysEncrypted_OverridesTheConnectionString()
    {
        using var connection = new SecureConnectionBuilder()
            .WithCredential(new StubCredentialProvider())
            .WithConnectionString("Server=localhost;Column Encryption Setting=Disabled;")
            .WithAlwaysEncrypted()
            .Build();

        Assert.Equal(SqlConnectionColumnEncryptionSetting.Enabled,
            new SqlConnectionStringBuilder(connection.ConnectionString).ColumnEncryptionSetting);
    }

    private const string KeyVaultConnectionString = "Server=from-key-vault;Database=master;";

    private static Mock<ISecretReader> CreateReader()
    {
        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync(KeyVaultConnectionString);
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
