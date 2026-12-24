using Azure.Core;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class WarmUpTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LeavesThePoolAndTheKeysReady(bool canUseTheKey)
    {
        const string keyPath = "https://vault.vault.azure.net/keys/local/1";
        var key = new LocalKeyStoreProvider();
        var name = $"warm_{Guid.NewGuid():N}";
        await using (var admin = await fixture.CreateOpenConnectionAsync())
        {
            await EncryptedTable.ExecuteAsync(admin, $"CREATE DATABASE [{name}];");
            await admin.ChangeDatabaseAsync(name);
            await EncryptedTable.CreateAsync(admin, key, keyPath);
        }
        await using var services = new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => canUseTheKey ? key : new LocalVault())
            .AddSecureSqlConnection(o =>
            {
                o.WarmUpOnStart = true;
                o.ConnectionString = new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
                {
                    InitialCatalog = name,
                    ApplicationName = name,
                    TrustServerCertificate = true
                }.ConnectionString;
            })
            .BuildServiceProvider();

        // Without the key, it only writes a warning.
        await services.GetServices<IHostedService>().Single().StartAsync(CancellationToken.None);

        Assert.Equal(canUseTheKey ? 1 : 0, key.Decryptions);
        await using (var admin = await fixture.CreateOpenConnectionAsync())
        {
            await using var command = admin.CreateCommand();
            command.CommandText = $"SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE program_name = '{name}';";
            Assert.Equal(1, await command.ExecuteScalarAsync());
        }
        if (!canUseTheKey)
            return;
        await using var connection = await services.GetRequiredService<ISecureSqlConnectionFactory>().OpenAsync();
        await EncryptedTable.AssertRoundtripAsync(connection);
    }
}
