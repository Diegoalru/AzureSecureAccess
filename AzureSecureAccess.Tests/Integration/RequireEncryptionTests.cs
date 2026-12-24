using System.ComponentModel.DataAnnotations;
using Azure.Core;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class RequireEncryptionTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string KeyPath = "https://vault.vault.azure.net/keys/local/1";
    private readonly LocalVault _keys = new(KeyPath);
    private readonly string _name = $"forced_{Guid.NewGuid():N}";

    [Theory]
    [InlineData(1)]
    [InlineData(10)] // Entity Framework Core sends several rows in another way.
    public async Task EncryptedColumns_WorkAsUsual(int count)
    {
        await using var services = await CreateAsync(encrypted: true);
        await using var context = CreateContext(services);

        for (var i = 0; i < count; i++)
            context.Add(CreatePerson($"id-{i}"));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var wanted = "id-0";
        var person = await context.People.SingleAsync(p => p.NationalId == wanted);
        Assert.Equal((new DateOnly(1990, 5, 17), Level.High, null, "Street 1"),
            (person.Birth, person.Risk, person.Notes, person.Home.Street));

        person.Notes = "changed";
        await context.SaveChangesAsync();
        var street = "Street 2";
        await context.People.Where(p => p.NationalId == wanted).ExecuteUpdateAsync(p => p.SetProperty(x => x.Home.Street, street));
        context.ChangeTracker.Clear();
        person = context.People.Single(p => p.NationalId == wanted);
        Assert.Equal(("changed", "Street 2"), (person.Notes, person.Home.Street));
        string[] several = ["id-0", "nobody"];
        Assert.Equal(1, await context.People.CountAsync(p => several.Contains(p.NationalId)));
        Assert.Equal(count - 1, await context.People.CountAsync(p => p.Notes == null));
    }

    [Fact]
    public async Task PlainColumns_NeverReceiveTheValue()
    {
        await using var services = await CreateAsync(encrypted: false);
        await using var context = CreateContext(services);
        var wanted = "confidential";

        context.Add(CreatePerson(wanted));
        var errors = new[]
        {
            await Assert.ThrowsAnyAsync<Exception>(() => context.SaveChangesAsync()),
            await Assert.ThrowsAnyAsync<Exception>(() => context.People.CountAsync(p => p.NationalId == wanted)),
            await Assert.ThrowsAnyAsync<Exception>(() => context.People.ExecuteUpdateAsync(p => p.SetProperty(x => x.NationalId, wanted)))
        };

        Assert.All(errors, error => Assert.Contains("ForceColumnEncryption", error.ToString(), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Constants_AreRejectedBeforeReachingTheServer()
    {
        await using var services = await CreateAsync(encrypted: true);
        await using var context = CreateContext(services);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => context.People.CountAsync(p => p.NationalId == "confidential"));

        Assert.Contains("variable", error.Message);
        Assert.DoesNotContain("confidential", error.Message);
    }

    [Fact]
    public async Task InsideJson_IsRejectedInsteadOfIgnored()
    {
        await using var services = new ServiceCollection()
            .AddSecureDbContext<JsonContext>(o => o.ConnectionString = "Server=unused")
            .BuildServiceProvider();
        await using var scope = services.CreateAsyncScope();

        var error = Assert.Throws<InvalidOperationException>(() => scope.ServiceProvider.GetRequiredService<JsonContext>().Model);

        Assert.Contains("JSON", error.Message);
    }

    private sealed class JsonContext(DbContextOptions<JsonContext> options) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Person>()
            .ComplexProperty(p => p.Home, home => home.ToJson().Property(a => a.Street).RequireEncryption());
    }

    private static Person CreatePerson(string id) => new()
    {
        NationalId = id, Birth = new DateOnly(1990, 5, 17), Risk = Level.High, Home = new Address { Street = "Street 1" }
    };

    private static PeopleContext CreateContext(IServiceProvider services)
        => services.GetRequiredService<IDbContextFactory<PeopleContext>>().CreateDbContext();

    private async Task<ServiceProvider> CreateAsync(bool encrypted)
    {
        await using (var connection = await fixture.CreateOpenConnectionAsync())
        {
            await EncryptedTable.ExecuteAsync(connection, $"CREATE DATABASE [{_name}];");
            await connection.ChangeDatabaseAsync(_name);
            await EncryptedTable.CreateAsync(connection, _keys, KeyPath);
            await EncryptedTable.ExecuteAsync(connection, $"""
                CREATE TABLE People (
                    Id INT IDENTITY PRIMARY KEY,
                    NationalId NVARCHAR(20) COLLATE Latin1_General_BIN2 {Encrypt("DETERMINISTIC")} NOT NULL,
                    Birth DATE {Encrypt("RANDOMIZED")} NOT NULL,
                    Risk NVARCHAR(10) {Encrypt("RANDOMIZED")} NOT NULL,
                    Notes NVARCHAR(MAX) {Encrypt("RANDOMIZED")} NULL,
                    Home_Street NVARCHAR(50) {Encrypt("RANDOMIZED")} NOT NULL);
                """);
        }

        return new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => _keys)
            .AddSecureSqlConnection(o => o.ConnectionString = new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
            {
                InitialCatalog = _name,
                TrustServerCertificate = true
            }.ConnectionString)
            .AddDbContextFactory<PeopleContext>((services, options)
                => options.UseSqlServer(services.GetRequiredService<ISecureSqlConnectionFactory>()))
            .BuildServiceProvider();

        string Encrypt(string type) => encrypted
            ? $"ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = CEK, ENCRYPTION_TYPE = {type}, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')"
            : "";
    }

    private sealed class PeopleContext(DbContextOptions<PeopleContext> options) : DbContext(options)
    {
        public DbSet<Person> People => Set<Person>();

        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Person>(person =>
        {
            person.Property(p => p.NationalId).RequireEncryption();
            person.Property(p => p.Birth).RequireEncryption();
            person.Property(p => p.Risk).HasConversion<string>().HasMaxLength(10).RequireEncryption();
            person.Property(p => p.Notes).RequireEncryption();
            person.ComplexProperty(p => p.Home).Property(a => a.Street).RequireEncryption();
        });
    }

    private sealed class Person
    {
        public int Id { get; init; }

        [MaxLength(20)]
        public required string NationalId { get; init; }

        public DateOnly Birth { get; init; }

        public Level Risk { get; init; }

        public string? Notes { get; set; }

        public required Address Home { get; init; }
    }

    private sealed class Address
    {
        [MaxLength(50)]
        public required string Street { get; init; }
    }

    private enum Level { Low, High }
}
