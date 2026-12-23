using System.ComponentModel.DataAnnotations;
using Azure.Core;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Key Vault is replaced by a stub reader and a local key.
/// </summary>
[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class EntityFrameworkCoreTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string KeyPath = "https://vault.vault.azure.net/keys/local/1";
    private const string OldPassword = "Old_password!1";
    private const string NewPassword = "New_password!2";

    private readonly LocalVault _keys = new(KeyPath);
    private readonly Mock<ISecretReader> _vault = new();
    private readonly ManualClock _clock = new();
    private readonly string _name = $"ef_{Guid.NewGuid():N}";

    [Fact]
    public async Task AddSecureDbContext_ReadsWritesAndFiltersEncryptedColumns()
    {
        await CreateDatabaseAsync();
        await using var services = CreateServices(s => s.AddSecureDbContext<DemoContext>(
            o => o.ConnectionStringSecretName = "sql", sql => sql.EnableRetryOnFailure()));

        await using (var scope = services.CreateAsyncScope())
            await AssertRoundtripAsync(scope.ServiceProvider.GetRequiredService<DemoContext>());

        // In a new scope, with the synchronous methods.
        using var other = services.CreateScope();
        Assert.Equal("from-ef", other.ServiceProvider.GetRequiredService<DemoContext>().Demo.Single().SecretValue);
        _vault.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UseSqlServer_WorksWithPoolsAndFactories(bool pooled)
    {
        await CreateDatabaseAsync();
        await using var services = CreateServices(s =>
        {
            s.AddSecureSqlConnection(o => o.ConnectionStringSecretName = "sql");
            if (pooled)
                s.AddPooledDbContextFactory<DemoContext>(Configure);
            else
                s.AddDbContextFactory<DemoContext>(Configure);
        });
        var contexts = services.GetRequiredService<IDbContextFactory<DemoContext>>();

        await using (var context = await contexts.CreateDbContextAsync())
            await AssertRoundtripAsync(context);
        await Task.WhenAll(Enumerable.Range(0, 20).Select(async _ =>
        {
            await using var context = await contexts.CreateDbContextAsync();
            Assert.Equal("from-ef", (await context.Demo.SingleAsync()).SecretValue);
        }));

        static void Configure(IServiceProvider services, DbContextOptionsBuilder options)
            => options.UseSqlServer(services.GetRequiredService<ISecureSqlConnectionFactory>());
    }

    [Fact]
    public async Task AfterRotatingThePassword_TheSameContextReconnects()
    {
        await CreateDatabaseAsync();
        await using var services = CreateServices(s => s.AddSecureDbContext<DemoContext>(o => o.ConnectionStringSecretName = "sql"));
        await using var scope = services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<DemoContext>();
        Assert.Equal(0, await context.Demo.CountAsync());

        SqlConnection.ClearAllPools();
        await using (var admin = await fixture.CreateOpenConnectionAsync())
            await EncryptedTable.ExecuteAsync(admin, $"ALTER LOGIN [{_name}] WITH PASSWORD = '{NewPassword}';");
        _clock.Advance(TimeSpan.FromMinutes(1));
        SetSecret(NewPassword);

        Assert.Equal(0, await context.Demo.CountAsync());
    }

    [Fact]
    public async Task Migrations_CanCreateTheEncryptedColumns()
    {
        await CreateDatabaseAsync();
        await using var services = CreateServices(s => s.AddSecureDbContext<MigratedContext>(o => o.ConnectionStringSecretName = "sql"));
        await using var scope = services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<MigratedContext>();

        await context.Database.MigrateAsync();

        context.Add(new Note { Text = "secret" });
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        Assert.Equal("secret", (await context.Notes.SingleAsync()).Text);
        Assert.Empty(await context.Database.GetPendingMigrationsAsync());
    }

    [Fact]
    public async Task ExplicitTransactions_Work()
    {
        await CreateDatabaseAsync();
        await using var services = CreateServices(s => s.AddSecureDbContext<DemoContext>(o => o.ConnectionStringSecretName = "sql"));
        await using var scope = services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<DemoContext>();

        await using (await context.Database.BeginTransactionAsync())
        {
            context.Add(new Demo { SecretValue = "rolled back" });
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await context.Demo.CountAsync());
    }

    private static async Task AssertRoundtripAsync(DemoContext context)
    {
        context.Add(new Demo { SecretValue = "from-ef" });
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        var wanted = "from-ef";
        Assert.Equal(wanted, (await context.Demo.SingleAsync(d => d.SecretValue == wanted)).SecretValue);
    }

    private ServiceProvider CreateServices(Action<IServiceCollection> configure)
    {
        SetSecret(OldPassword);
        var services = new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => _keys)
            .AddSingleton<ISecretReader>(new CachedSecretProvider(_vault.Object) { Clock = _clock });
        configure(services);
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
    }

    private void SetSecret(string password) => _vault
        .Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()))
        .ReturnsAsync(new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            InitialCatalog = _name,
            UserID = _name,
            Password = password,
            TrustServerCertificate = true
        }.ConnectionString);

    private async Task CreateDatabaseAsync()
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await EncryptedTable.ExecuteAsync(connection, $"CREATE DATABASE [{_name}]; CREATE LOGIN [{_name}] WITH PASSWORD = '{OldPassword}';");
        await connection.ChangeDatabaseAsync(_name);
        await EncryptedTable.ExecuteAsync(connection, $"CREATE USER [{_name}]; ALTER ROLE db_owner ADD MEMBER [{_name}];");
        await EncryptedTable.CreateAsync(connection, _keys, KeyPath);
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

    internal sealed class MigratedContext(DbContextOptions<MigratedContext> options) : DbContext(options)
    {
        public DbSet<Note> Notes => Set<Note>();
    }

    internal sealed class Note
    {
        public int Id { get; init; }

        [MaxLength(50)]
        public required string Text { get; init; }
    }

    [DbContext(typeof(MigratedContext))]
    [Migration("20260101000000_CreateNotes")]
    internal sealed class CreateNotes : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
            CREATE TABLE Notes (
                Id INT IDENTITY PRIMARY KEY,
                Text NVARCHAR(50) ENCRYPTED WITH (
                    COLUMN_ENCRYPTION_KEY = CEK,
                    ENCRYPTION_TYPE = RANDOMIZED,
                    ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
            """);
    }
}
