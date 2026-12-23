using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Moq;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Needs Docker but no Azure resources: Key Vault is replaced by a stub reader.
/// </summary>
[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class SecureConnectionBuilderIntegrationTests(SqlServerTestcontainerFixture fixture)
    : IClassFixture<SqlServerTestcontainerFixture>
{
    [Fact]
    public async Task BuildAsync_WithCaching_OpensConnectionsUsingASingleSecretRead()
    {
        var connectionString = fixture.Container.GetConnectionString() + ";Column Encryption Setting=Enabled";

        var reader = new Mock<ISecretReader>();
        reader.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync(connectionString);
        var credential = new Mock<ICredentialProvider>();
        credential.Setup(c => c.GetCredential()).Returns(Mock.Of<TokenCredential>());

        var builder = new SecureConnectionBuilder { SecretReaderFactory = (_, _, _) => reader.Object }
            .WithCredential(credential.Object)
            .WithConnectionStringFromKeyVault("vault", "sql")
            .WithCaching();

        for (var i = 0; i < 2; i++)
        {
            await using var connection = await builder.BuildAsync();
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 42;";
            Assert.Equal(42, await command.ExecuteScalarAsync());
        }

        reader.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Once);
    }
}
