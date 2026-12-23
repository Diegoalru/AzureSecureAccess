using System.ComponentModel.DataAnnotations;
using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.EntityFrameworkCore;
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
            await EncryptedTable.AssertRoundtripAsync(connection);
        }
        else
        {
            AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential);
            await using var connection = new SqlConnection(connectionString + ";Column Encryption Setting=Enabled");
            await connection.OpenAsync();
            await EncryptedTable.AssertRoundtripAsync(connection);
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
            await EncryptedTable.AssertRoundtripAsync(connection);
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
        await EncryptedTable.AssertRoundtripAsync(connection);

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
            await EncryptedTable.AssertRoundtripAsync(writer);
        }

        await using var connection = CreateBuilder(connectionString, keys).Build();
        await connection.OpenAsync();

        Assert.IsType<byte[]>(await EncryptedTable.ReadAsync(connection));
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
            await EncryptedTable.AssertRoundtripAsync(connection);
        }

        // Same server, database and pool: the key unwrapped above must not leak into this connection.
        await using (var connection = deniedBuilder.Build())
        {
            await connection.OpenAsync();
            await Assert.ThrowsAnyAsync<Exception>(() => EncryptedTable.ReadAsync(connection));
        }

        await using (var connection = allowedBuilder.Build())
        {
            await connection.OpenAsync();
            Assert.Equal(EncryptedTable.Value, await EncryptedTable.ReadAsync(connection));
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
        await EncryptedTable.AssertRoundtripAsync(sales);
        await EncryptedTable.AssertRoundtripAsync(people);
    }

    [Fact]
    public async Task EntityFrameworkCore_ReadsAndWritesEncryptedColumns()
    {
        var keys = new LocalKeyStoreProvider();
        var builder = CreateBuilder(await CreateEncryptedDatabaseAsync(keys, LocalKeyPath), keys).WithAlwaysEncrypted();

        await using var connection = await builder.OpenAsync();
        await using var context = new DemoContext(new DbContextOptionsBuilder<DemoContext>().UseSqlServer(connection).Options);
        context.Add(new Demo { SecretValue = "from-ef" });
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        // The filter travels encrypted too: the column is deterministic.
        var wanted = "from-ef";
        Assert.Equal(wanted, (await context.Demo.SingleAsync(d => d.SecretValue == wanted)).SecretValue);
    }

    private sealed class DemoContext(DbContextOptions<DemoContext> options) : DbContext(options)
    {
        public DbSet<Demo> Demo => Set<Demo>();
    }

    private sealed class Demo
    {
        public int Id { get; init; }

        [MaxLength(100)]
        public required string SecretValue { get; init; }
    }

    private static SecureConnectionBuilder CreateBuilder(string connectionString, SqlColumnEncryptionKeyStoreProvider keys) =>
        new SecureConnectionBuilder { KeyStoreProviderFactory = _ => keys }
            .WithCredential(CreateCredentialProvider())
            .WithConnectionString(connectionString);

    private static ICredentialProvider CreateCredentialProvider()
    {
        var credential = Mock.Of<TokenCredential>();
        return Mock.Of<ICredentialProvider>(p => p.GetCredential() == credential);
    }

    /// <summary>
    ///     The database goes away with the container.
    /// </summary>
    private async Task<string> CreateEncryptedDatabaseAsync(SqlColumnEncryptionKeyStoreProvider provider, string keyPath)
    {
        var database = $"AE_{Guid.NewGuid():N}";
        await using (var master = await fixture.CreateOpenConnectionAsync())
            await EncryptedTable.ExecuteAsync(master, $"CREATE DATABASE [{database}];");

        await using (var connection = await fixture.CreateOpenConnectionAsync(database))
            await EncryptedTable.CreateAsync(connection, provider, keyPath);

        return new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            InitialCatalog = database,
            TrustServerCertificate = true
        }.ConnectionString;
    }
}
