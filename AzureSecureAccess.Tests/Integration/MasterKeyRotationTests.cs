using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class MasterKeyRotationTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string OldKey = "https://vault.vault.azure.net/keys/local/1";
    private const string NewKey = "https://vault.vault.azure.net/keys/local/2";

    private readonly LocalVault _bothKeys = new(OldKey, NewKey);

    [Fact]
    public async Task Rotation_KeepsTheData_AndLetsApplicationsChangeKeysInBetween()
    {
        await using var admin = await CreateDatabaseAsync();
        var second = Convert.ToHexString(_bothKeys.EncryptColumnEncryptionKey(OldKey, "RSA_OAEP", new byte[32]));
        await EncryptedTable.ExecuteAsync(admin, $"""
            CREATE COLUMN ENCRYPTION KEY [CEK]]2]
            WITH VALUES (COLUMN_MASTER_KEY = CMK, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{second});
            """);
        await using (var connection = await OpenAsync(admin.Database, _bothKeys))
            await EncryptedTable.AssertRoundtripAsync(connection);

        await EncryptedTable.ExecuteAsync(admin, await CreateRotationScriptAsync(admin));
        await AssertReadsAsync(admin.Database, _bothKeys.With(OldKey));
        await AssertReadsAsync(admin.Database, _bothKeys.With(NewKey));

        await EncryptedTable.ExecuteAsync(admin, await CreateCleanupScriptAsync(admin));
        await AssertReadsAsync(admin.Database, _bothKeys.With(NewKey));
        await Assert.ThrowsAnyAsync<Exception>(() => AssertReadsAsync(admin.Database, _bothKeys.With(OldKey)));
        var keys = await ColumnKeys.ReadAsync(admin, CancellationToken.None);
        Assert.Equal(["CEK", "CEK]2"], keys.Select(key => key.Name).Order(StringComparer.Ordinal));
        Assert.All(keys, key => Assert.Equal("CMK2", key.MasterKeyName));
    }

    [Fact]
    public async Task Cleanup_BeforeTheRotation_Refuses()
    {
        await using var admin = await CreateDatabaseAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => CreateCleanupScriptAsync(admin));

        Assert.Contains("data would be lost", ex.Message);
    }

    [Fact]
    public async Task Cleanup_WhenTheNewValueIsAnotherKey_Refuses()
    {
        await using var admin = await CreateDatabaseAsync();
        var unrelated = Convert.ToHexString(_bothKeys.EncryptColumnEncryptionKey(NewKey, "RSA_OAEP", new byte[32]));
        await EncryptedTable.ExecuteAsync(admin, $"""
            CREATE COLUMN MASTER KEY CMK2 WITH (KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT', KEY_PATH = '{NewKey}');
            ALTER COLUMN ENCRYPTION KEY CEK ADD VALUE (COLUMN_MASTER_KEY = CMK2, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{unrelated});
            """);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => CreateCleanupScriptAsync(admin));

        Assert.Contains("different values", ex.Message);
    }

    [Fact]
    public async Task Rotation_TwiceInARow_Refuses()
    {
        await using var admin = await CreateDatabaseAsync();
        await EncryptedTable.ExecuteAsync(admin, await CreateRotationScriptAsync(admin));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => CreateRotationScriptAsync(admin));

        Assert.Contains("Finish that rotation first", ex.Message);
    }

    [Theory]
    [InlineData("CMK", OldKey, "already uses")]
    [InlineData("Missing", NewKey, "No column encryption key uses")]
    public async Task Rotation_WithWrongKeys_Refuses(string oldName, string newKey, string message)
    {
        await using var admin = await CreateDatabaseAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => AlwaysEncryptedKeys.CreateRotationScriptAsync(
            admin, _bothKeys, new Uri(newKey), "CMK2", oldName, CancellationToken.None));

        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public async Task RotationScript_WhenOneStatementFails_ChangesNothing()
    {
        await using var admin = await CreateDatabaseAsync();
        var script = (await CreateRotationScriptAsync(admin)).Replace("ALTER COLUMN ENCRYPTION KEY [CEK]", "ALTER COLUMN ENCRYPTION KEY [Gone]");

        await Assert.ThrowsAsync<SqlException>(() => EncryptedTable.ExecuteAsync(admin, script));

        await EncryptedTable.ExecuteAsync(admin, await CreateRotationScriptAsync(admin));
    }

    private Task<string> CreateRotationScriptAsync(SqlConnection admin) => AlwaysEncryptedKeys.CreateRotationScriptAsync(
        admin, _bothKeys, new Uri(NewKey), "CMK2", "CMK", CancellationToken.None);

    private Task<string> CreateCleanupScriptAsync(SqlConnection admin)
        => AlwaysEncryptedKeys.CreateRotationCleanupScriptAsync(admin, _bothKeys, "CMK", CancellationToken.None);

    private async Task<SqlConnection> CreateDatabaseAsync()
    {
        var connection = await fixture.CreateOpenConnectionAsync();
        var name = $"rotation_{Guid.NewGuid():N}";
        await EncryptedTable.ExecuteAsync(connection, $"CREATE DATABASE [{name}];");
        await connection.ChangeDatabaseAsync(name);
        await EncryptedTable.CreateAsync(connection, _bothKeys, OldKey);
        return connection;
    }

    private async Task<SqlConnection> OpenAsync(string database, SqlColumnEncryptionKeyStoreProvider keys)
    {
        var connectionString = new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            InitialCatalog = database,
            TrustServerCertificate = true
        }.ConnectionString;
        var connection = new EncryptedConnectionFactory(keys).Create(connectionString, enableAlwaysEncrypted: true);
        await connection.OpenAsync();
        return connection;
    }

    private async Task AssertReadsAsync(string database, SqlColumnEncryptionKeyStoreProvider keys)
    {
        await using var connection = await OpenAsync(database, keys);
        Assert.Equal(EncryptedTable.Value, await EncryptedTable.ReadAsync(connection));
    }
}
