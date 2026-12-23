using System.Data;
using System.Security.Cryptography;
using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class AlwaysEncryptedIntegrationTests(SqlServerTestcontainerFixture fixture)
    : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string LocalKeyPath = "https://vault.vault.azure.net/keys/local/1";

    [AzureTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Roundtrip_UsingAzureKeyVault(bool perConnection)
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        var credentials = new ClientSecretCredentialProvider(settings.TenantId!, settings.ClientId!, settings.ClientSecret!);
        var credential = credentials.GetCredential();
        var connectionString = await CreateEncryptedDatabaseAsync(
            new SqlColumnEncryptionAzureKeyVaultProvider(credential), settings.KeyId!);

        if (perConnection)
        {
            await using var connection = new SecureConnectionBuilder()
                .WithCredential(credentials)
                .WithConnectionString(connectionString)
                .WithAlwaysEncrypted()
                .Build();
            await connection.OpenAsync();
            await AssertRoundtripAsync(connection);
        }
        else
        {
            AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential);
            await using var connection = new SqlConnection(connectionString + ";Column Encryption Setting=Enabled");
            await connection.OpenAsync();
            await AssertRoundtripAsync(connection);
        }
    }

    [AzureFact]
    public async Task Factory_ReadsConnectionStringAndKeysFromAzureKeyVault()
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        var credentials = new ClientSecretCredentialProvider(settings.TenantId!, settings.ClientId!, settings.ClientSecret!);
        var connectionString = await CreateEncryptedDatabaseAsync(
            new SqlColumnEncryptionAzureKeyVaultProvider(credentials.GetCredential()), settings.KeyId!);
        var secretName = $"test-sql-{Guid.NewGuid():N}";
        await using var services = new ServiceCollection()
            .AddSingleton<ICredentialProvider>(credentials)
            .AddAzureSecureAccess(o => o.KeyVaultName = settings.KeyVaultName)
            .AddSecureSqlConnection(o => o.ConnectionStringSecretName = secretName)
            .BuildServiceProvider();
        var secrets = services.GetRequiredService<ISecretManager>();

        await secrets.SetSecretValueAsync(secretName, connectionString);
        try
        {
            await using var connection = await services.GetRequiredService<ISecureSqlConnectionFactory>().OpenAsync();
            await AssertRoundtripAsync(connection);
        }
        finally
        {
            await secrets.DeleteSecretAsync(secretName);
        }
    }

    [Fact]
    public async Task Builder_EncryptsAndDecrypts_ReusingTheUnwrappedKeyProvider()
    {
        var keys = new LocalKeyStoreProvider();
        var connectionString = await CreateEncryptedDatabaseAsync(keys, LocalKeyPath);
        var builder = CreateBuilder(connectionString, keys).WithAlwaysEncrypted();

        await using var connection = builder.Build();
        await connection.OpenAsync();
        await AssertRoundtripAsync(connection);

        Assert.True(keys.Decryptions > 0);
    }

    [Fact]
    public async Task Builder_WithoutAlwaysEncrypted_ReadsCiphertext()
    {
        var keys = new LocalKeyStoreProvider();
        var connectionString = await CreateEncryptedDatabaseAsync(keys, LocalKeyPath);
        await using (var writer = CreateBuilder(connectionString, keys).WithAlwaysEncrypted().Build())
        {
            await writer.OpenAsync();
            await AssertRoundtripAsync(writer);
        }

        await using var connection = CreateBuilder(connectionString, keys).Build();
        await connection.OpenAsync();

        Assert.IsType<byte[]>(await ReadAsync(connection));
    }

    [Fact]
    public async Task Builders_WithDifferentIdentities_DoNotShareKeys()
    {
        var allowed = new LocalKeyStoreProvider();
        var connectionString = await CreateEncryptedDatabaseAsync(allowed, LocalKeyPath);
        var allowedBuilder = CreateBuilder(connectionString, allowed).WithAlwaysEncrypted();
        var deniedBuilder = CreateBuilder(connectionString, new LocalKeyStoreProvider()).WithAlwaysEncrypted();

        await using (var connection = allowedBuilder.Build())
        {
            await connection.OpenAsync();
            await AssertRoundtripAsync(connection);
        }

        // Same server, database and pool: the key unwrapped above must not leak into this connection.
        await using (var connection = deniedBuilder.Build())
        {
            await connection.OpenAsync();
            await Assert.ThrowsAnyAsync<Exception>(() => ReadAsync(connection));
        }

        await using (var connection = allowedBuilder.Build())
        {
            await connection.OpenAsync();
            Assert.Equal(Value, await ReadAsync(connection));
        }
    }

    [Fact]
    public async Task KeyedFactories_OpenTwoDatabasesWithTheirOwnKeys()
    {
        var keysByCredential = new Dictionary<TokenCredential, LocalKeyStoreProvider>();
        var collection = new ServiceCollection();
        collection.AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(c => keysByCredential[c]);
        foreach (var name in new[] { "sales", "people" })
        {
            var credentials = CreateCredentialProvider();
            var keys = keysByCredential[credentials.GetCredential()] = new LocalKeyStoreProvider();
            var connectionString = await CreateEncryptedDatabaseAsync(keys, LocalKeyPath);
            collection.AddSecureSqlConnection(name, o =>
            {
                o.ConnectionString = connectionString;
                o.AlwaysEncryptedCredential = credentials;
            });
        }

        await using var services = collection.BuildServiceProvider();
        await using var sales = await services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("sales").OpenAsync();
        await using var people = await services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("people").OpenAsync();

        Assert.NotEqual(sales.Database, people.Database);
        await AssertRoundtripAsync(sales);
        await AssertRoundtripAsync(people);
    }

    private const string Value = "always-encrypted";

    private static SecureConnectionBuilder CreateBuilder(string connectionString, SqlColumnEncryptionKeyStoreProvider keys) =>
        new SecureConnectionBuilder { KeyStoreProviderFactory = _ => keys }
            .WithCredential(CreateCredentialProvider())
            .WithConnectionString(connectionString);

    private static ICredentialProvider CreateCredentialProvider()
    {
        var credential = Mock.Of<TokenCredential>();
        return Mock.Of<ICredentialProvider>(p => p.GetCredential() == credential);
    }

    private static async Task AssertRoundtripAsync(SqlConnection connection)
    {
        await using var insert = connection.CreateCommand();
        insert.CommandText = "INSERT INTO dbo.Demo (SecretValue) VALUES (@value);";
        insert.Parameters.Add(new SqlParameter("@value", SqlDbType.NVarChar, 100) { Value = Value });
        await insert.ExecuteNonQueryAsync();

        Assert.Equal(Value, await ReadAsync(connection));
    }

    private static async Task<object?> ReadAsync(SqlConnection connection)
    {
        await using var select = connection.CreateCommand();
        select.CommandText = "SELECT TOP 1 SecretValue FROM dbo.Demo;";
        return await select.ExecuteScalarAsync();
    }

    /// <summary>
    ///     The database goes away with the container.
    /// </summary>
    private async Task<string> CreateEncryptedDatabaseAsync(SqlColumnEncryptionKeyStoreProvider provider, string keyPath)
    {
        var database = $"AE_{Guid.NewGuid():N}";
        await using (var master = await fixture.CreateOpenConnectionAsync())
            await ExecuteAsync(master, $"CREATE DATABASE [{database}];");

        var wrappedKey = Convert.ToHexString(
            provider.EncryptColumnEncryptionKey(keyPath, "RSA_OAEP", RandomNumberGenerator.GetBytes(32)));
        await using var connection = await fixture.CreateOpenConnectionAsync(database);
        await ExecuteAsync(connection, $"""
            CREATE COLUMN MASTER KEY CMK WITH (KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT', KEY_PATH = '{keyPath}');
            """);
        await ExecuteAsync(connection, $"""
            CREATE COLUMN ENCRYPTION KEY CEK
            WITH VALUES (COLUMN_MASTER_KEY = CMK, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{wrappedKey});
            """);
        await ExecuteAsync(connection, """
            CREATE TABLE dbo.Demo (
                Id INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
                SecretValue NVARCHAR(100) COLLATE Latin1_General_BIN2 ENCRYPTED WITH (
                    COLUMN_ENCRYPTION_KEY = CEK,
                    ENCRYPTION_TYPE = DETERMINISTIC,
                    ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
            """);

        return new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            InitialCatalog = database,
            TrustServerCertificate = true
        }.ConnectionString;
    }

    private static async Task ExecuteAsync(SqlConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}
