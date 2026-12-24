using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.Tests.EntityFrameworkCore;

public class IsEncryptedTests
{
    [Fact]
    public void WritesTheEncryptionOfEachColumn()
    {
        var sql = CreateSql(item =>
        {
            item.Property(i => i.Text).IsEncrypted();
            item.Property(i => i.Kind).HasConversion<string>().HasMaxLength(10).IsEncrypted(ColumnEncryption.Deterministic, "Other]Key");
            item.Property(i => i.Number).IsEncrypted(ColumnEncryption.Deterministic);
        });

        const string algorithm = "ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')";
        Assert.Contains($"[Text] nvarchar(max) ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = [ColumnEncryptionKey], ENCRYPTION_TYPE = RANDOMIZED, {algorithm} NOT NULL", sql);
        Assert.Contains($"[Kind] nvarchar(10) COLLATE Latin1_General_BIN2 ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = [Other]]Key], ENCRYPTION_TYPE = DETERMINISTIC, {algorithm} NOT NULL", sql);
        Assert.Contains($"[Number] int ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = [ColumnEncryptionKey], ENCRYPTION_TYPE = DETERMINISTIC, {algorithm} NOT NULL", sql);
        Assert.Contains("[Id] int NOT NULL IDENTITY", sql);
    }

    [Fact]
    public void AnotherBin2Collation_IsKept()
        => Assert.Contains("COLLATE Modern_Spanish_BIN2 ENCRYPTED",
            CreateSql(item => item.Property(i => i.Text).UseCollation("Modern_Spanish_BIN2").IsEncrypted(ColumnEncryption.Deterministic)));

    [Fact]
    public void InAComplexType_IsEncryptedToo()
        => Assert.Contains("[Place_City] nvarchar(max) ENCRYPTED WITH",
            CreateSql(item => item.ComplexProperty(i => i.Place).Property(p => p.City).IsEncrypted()));

    public static TheoryData<string, Action<EntityTypeBuilder<Item>>> Mistakes => new()
    {
        { "default", item => item.Property(i => i.Number).HasDefaultValue(1).IsEncrypted() },
        { "default", item => item.Property(i => i.Text).HasDefaultValueSql("'a'").IsEncrypted() },
        { "compute", item => item.Property(i => i.Text).HasComputedColumnSql("'a'").IsEncrypted() },
        { "_BIN2", item => item.Property(i => i.Text).UseCollation("Modern_Spanish_CI_AS").IsEncrypted(ColumnEncryption.Deterministic) }
    };

    [Theory]
    [MemberData(nameof(Mistakes), DisableDiscoveryEnumeration = true)]
    public void WhatSqlServerDoesNotAllow_FailsWithAReason(string reason, Action<EntityTypeBuilder<Item>> configure)
    {
        var error = Assert.Throws<InvalidOperationException>(() => CreateSql(configure));

        Assert.Contains("cannot be encrypted", error.Message);
        Assert.Contains(reason, error.Message);
    }

    [Fact]
    public void SeedData_IsRejectedWithoutShowingIt()
    {
        var error = Assert.Throws<InvalidOperationException>(() => CreateSql(item =>
        {
            item.Ignore(i => i.Place);
            item.Property(i => i.Text).IsEncrypted();
            item.HasData(new Item { Id = 1, Text = "confidential" });
        }));

        Assert.Contains("HasData()", error.Message);
        Assert.DoesNotContain("confidential", error.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("PLAIN:Key")]
    [InlineData("RANDOMIZED:")]
    [InlineData("RANDOMIZED, x = 1:Key")]
    public void AnUnknownAnnotation_NeverReachesTheSql(string value)
    {
        using var services = CreateServices(_ => { });
        var context = services.GetRequiredService<ItemContext>();
        var operation = new AddColumnOperation { Table = "Items", Name = "New", ClrType = typeof(string), ColumnType = "nvarchar(10)" };
        operation.AddAnnotation("AzureSecureAccess:Encryption", value);

        Assert.Throws<InvalidOperationException>(() => context.GetService<IMigrationsSqlGenerator>().Generate([operation]));
    }

    [Fact]
    public void InvalidArguments_AreRejected()
    {
        var property = new ModelBuilder().Entity<Item>().Property(i => i.Text);

        Assert.Throws<ArgumentException>(() => property.IsEncrypted(keyName: " "));
        Assert.Throws<ArgumentOutOfRangeException>(() => property.IsEncrypted((ColumnEncryption)7));
    }

    private static string CreateSql(Action<EntityTypeBuilder<Item>> configure)
    {
        using var services = CreateServices(configure);
        var context = services.GetRequiredService<ItemContext>();
        return context.Database.GenerateCreateScript();
    }

    private static ServiceProvider CreateServices(Action<EntityTypeBuilder<Item>> configure)
        => new ServiceCollection()
            .AddSingleton(configure)
            .AddSecureDbContext<ItemContext>(o => o.ConnectionString = "Server=unused")
            .BuildServiceProvider();

    private sealed class ItemContext(DbContextOptions<ItemContext> options, Action<EntityTypeBuilder<Item>> configure)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Item>().ComplexProperty(i => i.Place);
            configure(modelBuilder.Entity<Item>());
        }

        // Each test has its own model.
        protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
            => optionsBuilder.ReplaceService<IModelCacheKeyFactory, NoCache>();
    }

    private sealed class NoCache : IModelCacheKeyFactory
    {
        public object Create(DbContext context, bool designTime) => new();
    }

    public enum Kind { First, Second }

    public sealed class Place
    {
        public string City { get; init; } = "";
    }

    public sealed class Item
    {
        public int Id { get; init; }
        public string Text { get; init; } = "";
        public int Number { get; init; }
        public Kind Kind { get; init; }
        public Place Place { get; init; } = new();
    }
}
