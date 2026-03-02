using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;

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
