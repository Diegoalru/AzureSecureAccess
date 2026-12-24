using System.ComponentModel.DataAnnotations;
using Azure.Core;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Each context is one version of the same model. The migrations are the differences between them.
/// </summary>
[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class EncryptedMigrationsTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>, IAsyncDisposable
{
    private const string KeyPath = "https://vault.vault.azure.net/keys/local/1";
    private readonly LocalVault _keys = new(KeyPath);
    private readonly string _name = $"migrations_{Guid.NewGuid():N}";
    private readonly List<ServiceProvider> _services = [];

    [Fact]
    public async Task CreatesEncryptedColumns()
    {
        await CreateDatabaseAsync();
        await using var context = Create<Encrypted>();

        await MigrateAsync(null, context);

        Assert.Equal(
            ["Birth RANDOMIZED CEK ", "City RANDOMIZED odd ]key SQL_Latin1_General_CP1_CI_AS", "Name plain  SQL_Latin1_General_CP1_CI_AS", "NationalId DETERMINISTIC CEK Latin1_General_BIN2"],
            await ReadColumnsAsync());
        await AssertRoundtripAsync(context);
    }

    [Fact]
    public async Task AddingAColumn_EncryptsIt()
    {
        await CreateDatabaseAsync();
        await using var before = Create<WithoutNationalId>();
        await using var after = Create<Encrypted>();
        await MigrateAsync(null, before);

        var added = Assert.Single(await MigrateAsync(before, after), o => o is AddColumnOperation);

        // The default that Entity Framework Core gives to new required columns.
        Assert.Equal("", ((AddColumnOperation)added).DefaultValue);
        Assert.Contains("NationalId DETERMINISTIC CEK Latin1_General_BIN2", await ReadColumnsAsync());
        await AssertRoundtripAsync(after);
    }

    [Fact]
    public async Task AnEmptyColumn_IsCreatedAgain_AndCanGoBack()
    {
        await CreateDatabaseAsync();
        await using var plain = Create<Plain>();
        await using var encrypted = Create<Encrypted>();
        await MigrateAsync(null, plain);
        var before = await ReadColumnsAsync();

        await MigrateAsync(plain, encrypted);
        Assert.Contains("NationalId DETERMINISTIC CEK Latin1_General_BIN2", await ReadColumnsAsync());
        Assert.Equal(1, await CountUniqueIndexesAsync());
        await AssertRoundtripAsync(encrypted);

        await encrypted.People.ExecuteDeleteAsync();
        await MigrateAsync(encrypted, plain);
        Assert.Equal(before, await ReadColumnsAsync());
        Assert.Equal(1, await CountUniqueIndexesAsync());
    }

    [Fact]
    public async Task WithData_FailsWithoutChangingAnything_UntilSomethingElseEncryptsIt()
    {
        await CreateDatabaseAsync();
        await using var plain = Create<Plain>();
        await using var encrypted = Create<Encrypted>();
        await MigrateAsync(null, plain);
        // Not with the context: SqlClient would remember, for that same INSERT, that the columns are not encrypted.
        await ExecuteAsync("INSERT INTO hr.People (Name, NationalId, Birth, City) VALUES ('Ana', '1', '1990-05-17', 'Cartago');");
        var before = await ReadColumnsAsync();

        var error = await Assert.ThrowsAsync<SqlException>(() => MigrateAsync(plain, encrypted));

        Assert.Contains("must be encrypted before this migration", error.Message);
        Assert.Contains("encrypt-existing-data.md", error.Message);
        Assert.Equal(before, await ReadColumnsAsync());
        Assert.Equal("1", (await plain.People.AsNoTracking().SingleAsync()).NationalId);

        // Stands in for the tools of SQL Server, which replace the table by an encrypted copy.
        await ExecuteAsync("DROP TABLE hr.People;");
        await MigrateAsync(null, encrypted);
        encrypted.Add(CreatePerson("1"));
        await encrypted.SaveChangesAsync();
        encrypted.ChangeTracker.Clear();

        await MigrateAsync(plain, encrypted);
        var wanted = "1";
        Assert.Equal(1, await encrypted.People.CountAsync(p => p.NationalId == wanted));

        error = await Assert.ThrowsAsync<SqlException>(() => MigrateAsync(encrypted, plain));
        Assert.Contains("must be decrypted before this migration", error.Message);
    }

    [Fact]
    public async Task OtherChanges_KeepTheEncryption()
    {
        await CreateDatabaseAsync();
        await using var before = Create<Encrypted>();
        await using var after = Create<OptionalCity>();
        await MigrateAsync(null, before);
        await AssertRoundtripAsync(before);
        var columns = await ReadColumnsAsync();

        Assert.IsType<AlterColumnOperation>(Assert.Single(await MigrateAsync(before, after)));

        Assert.Equal(columns, await ReadColumnsAsync());
        Assert.Equal(1, await after.People.CountAsync());

        // And back. Entity Framework Core would replace empty values by a default one, which cannot be encrypted.
        await MigrateAsync(after, before);
        Assert.Equal(columns, await ReadColumnsAsync());
    }

    [Fact]
    public async Task TheScript_IsIdempotent()
    {
        await CreateDatabaseAsync();
        await using var plain = Create<Plain>();
        await using var encrypted = Create<Encrypted>();
        await MigrateAsync(null, plain);
        var script = string.Join(Environment.NewLine, GetCommands(plain, encrypted, MigrationsSqlGenerationOptions.Script | MigrationsSqlGenerationOptions.Idempotent)
            .Select(c => $"IF 1 = 1\nBEGIN\n{c.CommandText}\nEND;"));

        await ExecuteAsync(script);
        await ExecuteAsync(script);

        await AssertRoundtripAsync(encrypted);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var services in _services)
            await services.DisposeAsync();
    }

    private static async Task<IReadOnlyList<MigrationOperation>> MigrateAsync(PeopleContext? from, PeopleContext to)
    {
        await to.GetService<IMigrationCommandExecutor>().ExecuteNonQueryAsync(
            GetCommands(from, to, MigrationsSqlGenerationOptions.Default), to.GetService<Microsoft.EntityFrameworkCore.Storage.IRelationalConnection>());
        return GetOperations(from, to);
    }

    private static IReadOnlyList<MigrationCommand> GetCommands(PeopleContext? from, PeopleContext to, MigrationsSqlGenerationOptions options)
        => to.GetService<IMigrationsSqlGenerator>().Generate(GetOperations(from, to), GetModel(to), options);

    private static IReadOnlyList<MigrationOperation> GetOperations(PeopleContext? from, PeopleContext to)
        => to.GetService<IMigrationsModelDiffer>().GetDifferences(from is null ? null : GetModel(from).GetRelationalModel(), GetModel(to).GetRelationalModel());

    private static IModel GetModel(DbContext context) => context.GetService<IDesignTimeModel>().Model;

    private static async Task AssertRoundtripAsync(PeopleContext context)
    {
        context.Add(CreatePerson("1-23"));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        var wanted = "1-23";
        Assert.Equal((new DateOnly(1990, 5, 17), "Cartago"), await context.People.Where(p => p.NationalId == wanted)
            .Select(p => ValueTuple.Create(p.Birth, p.City)).SingleAsync());
    }

    private static Person CreatePerson(string id) => new() { Name = "Ana", NationalId = id, Birth = new DateOnly(1990, 5, 17), City = "Cartago" };

    private T Create<T>() where T : PeopleContext
    {
        var services = new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => _keys)
            .AddSecureDbContext<T>(o => o.ConnectionString = new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
            {
                InitialCatalog = _name,
                TrustServerCertificate = true
            }.ConnectionString)
            .BuildServiceProvider();
        _services.Add(services);
        return services.CreateScope().ServiceProvider.GetRequiredService<T>();
    }

    private async Task CreateDatabaseAsync()
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await EncryptedTable.ExecuteAsync(connection, $"CREATE DATABASE [{_name}];");
        await connection.ChangeDatabaseAsync(_name);
        await EncryptedTable.ExecuteAsync(connection, AlwaysEncryptedKeys.CreateScript(_keys, new Uri(KeyPath), "CMK", "CEK"));
        await EncryptedTable.ExecuteAsync(connection, AlwaysEncryptedKeys.CreateScript(_keys, new Uri(KeyPath), "CMK2", "odd ]key"));
    }

    private async Task ExecuteAsync(string sql)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(_name);
        await EncryptedTable.ExecuteAsync(connection, sql);
    }

    private async Task<List<string>> ReadColumnsAsync()
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(_name);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT CONCAT(c.name, ' ', ISNULL(c.encryption_type_desc, 'plain') COLLATE DATABASE_DEFAULT, ' ', k.name, ' ', c.collation_name COLLATE DATABASE_DEFAULT)
            FROM sys.columns c LEFT JOIN sys.column_encryption_keys k ON k.column_encryption_key_id = c.column_encryption_key_id
            WHERE c.object_id = OBJECT_ID('hr.People') AND c.name <> 'Id' ORDER BY c.name;
            """;
        await using var reader = await command.ExecuteReaderAsync();
        var columns = new List<string>();
        while (await reader.ReadAsync())
            columns.Add(reader.GetString(0));
        return columns;
    }

    private async Task<int> CountUniqueIndexesAsync()
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(_name);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID('hr.People') AND is_unique = 1 AND is_primary_key = 0;";
        return (int)(await command.ExecuteScalarAsync())!;
    }

    private abstract class PeopleContext(DbContextOptions options) : DbContext(options)
    {
        public DbSet<Person> People => Set<Person>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.HasDefaultSchema("hr");
            modelBuilder.Entity<Person>().HasIndex(p => p.NationalId).IsUnique();
        }
    }

    private sealed class Plain(DbContextOptions<Plain> options) : PeopleContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.Entity<Person>().Property(p => p.City).HasDefaultValue("");
        }
    }

    private sealed class Encrypted(DbContextOptions<Encrypted> options) : EncryptedContext(options);

    private abstract class EncryptedContext(DbContextOptions options) : PeopleContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.Entity<Person>().Property(p => p.NationalId).IsEncrypted(ColumnEncryption.Deterministic, "CEK");
            modelBuilder.Entity<Person>().Property(p => p.Birth).IsEncrypted(keyName: "CEK");
            modelBuilder.Entity<Person>().Property(p => p.City).IsEncrypted(keyName: "odd ]key");
        }
    }

    private sealed class OptionalCity(DbContextOptions<OptionalCity> options) : EncryptedContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.Entity<Person>().Property(p => p.City).IsRequired(false);
        }
    }

    private sealed class WithoutNationalId(DbContextOptions<WithoutNationalId> options) : PeopleContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.HasDefaultSchema("hr");
            modelBuilder.Entity<Person>().Ignore(p => p.NationalId);
            modelBuilder.Entity<Person>().Property(p => p.Birth).IsEncrypted(keyName: "CEK");
            modelBuilder.Entity<Person>().Property(p => p.City).IsEncrypted(keyName: "odd ]key");
        }
    }

    private sealed class Person
    {
        public int Id { get; init; }

        [MaxLength(50)]
        public required string Name { get; init; }

        [MaxLength(20)]
        public required string NationalId { get; init; }

        public DateOnly Birth { get; init; }

        [MaxLength(50)]
        public required string City { get; init; }
    }
}
