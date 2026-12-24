using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;
using Microsoft.EntityFrameworkCore.Metadata.Conventions.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.EntityFrameworkCore;

/// <summary>
///     Applies <c>RequireEncryption()</c> and <c>IsEncrypted()</c> once the model is complete, when the type of each column is known.
/// </summary>
internal sealed class ForcedEncryptionConvention(IRelationalTypeMappingSource mappings) : IModelFinalizingConvention
{
    internal const string Annotation = "AzureSecureAccess:RequireEncryption";

    public void ProcessModelFinalizing(IConventionModelBuilder modelBuilder, IConventionContext<IConventionModelBuilder> context)
    {
        foreach (var property in modelBuilder.Metadata.GetEntityTypes().SelectMany(GetProperties))
        {
            var encryption = ColumnEncryptionClause.Find(property);
            if (encryption is null && property.FindAnnotation(Annotation)?.Value is not true)
                continue;
            if (property.DeclaringType.IsMappedToJson())
                throw CreateException(property, "it is stored inside a JSON column.");

            var mapping = (RelationalTypeMapping?)property.FindTypeMapping() ?? mappings.FindMapping((IProperty)property)
                ?? throw new InvalidOperationException($"Property '{property.DeclaringType.DisplayName()}.{property.Name}' has no column type.");
            if (encryption is not null)
                Validate(property, encryption, mapping.Converter?.ProviderClrType ?? mapping.ClrType);
            property.SetTypeMapping(new ForcedEncryptionTypeMapping(mapping));
        }
    }

    private static void Validate(IConventionProperty property, ColumnEncryptionClause encryption, Type storedType)
    {
        if (property.FindAnnotation(RelationalAnnotationNames.DefaultValue) is not null || property.GetDefaultValueSql() is not null)
            throw CreateException(property, "encrypted columns do not accept default values.");
        if (property.GetComputedColumnSql() is not null)
            throw CreateException(property, "SQL Server cannot compute the value of an encrypted column.");

        // SQL Server only compares encrypted text with these collations.
        if (encryption.Type != "DETERMINISTIC" || storedType != typeof(string))
            return;
        var collation = property.GetCollation();
        if (collation is null)
            property.SetCollation("Latin1_General_BIN2");
        else if (!collation.EndsWith("_BIN2", StringComparison.OrdinalIgnoreCase))
            throw CreateException(property, $"deterministic encryption needs a collation that ends in _BIN2, not '{collation}'.");
    }

    private static InvalidOperationException CreateException(IConventionProperty property, string reason)
        => new($"Property '{property.DeclaringType.DisplayName()}.{property.Name}' cannot be encrypted: {reason}");

    private static IEnumerable<IConventionProperty> GetProperties(IConventionTypeBase type)
        => type.GetDeclaredProperties().Concat(type.GetDeclaredComplexProperties().SelectMany(complex => GetProperties(complex.ComplexType)));
}

internal sealed class ForcedEncryptionConventionPlugin(IRelationalTypeMappingSource mappings) : IConventionSetPlugin
{
    public ConventionSet ModifyConventions(ConventionSet conventionSet)
    {
        conventionSet.Add(new ForcedEncryptionConvention(mappings));
        return conventionSet;
    }
}

/// <summary>
///     Adds the convention to the contexts that use this library.
/// </summary>
internal sealed class SecureAccessOptionsExtension : IDbContextOptionsExtension
{
    public DbContextOptionsExtensionInfo Info => field ??= new ExtensionInfo(this);

    public void ApplyServices(IServiceCollection services)
    {
        new EntityFrameworkRelationalServicesBuilder(services).TryAdd<IConventionSetPlugin, ForcedEncryptionConventionPlugin>();
        // Added without trying, so they win over the ones of SQL Server whatever the order.
        services.AddSingleton<IRelationalAnnotationProvider, EncryptedColumnAnnotationProvider>();
        services.AddScoped<IMigrationsSqlGenerator, EncryptedColumnMigrationsSqlGenerator>();
    }

    public void Validate(IDbContextOptions options)
    {
    }

    private sealed class ExtensionInfo(IDbContextOptionsExtension extension) : DbContextOptionsExtensionInfo(extension)
    {
        public override bool IsDatabaseProvider => false;

        public override string LogFragment => "";

        public override int GetServiceProviderHashCode() => 0;

        public override bool ShouldUseSameServiceProvider(DbContextOptionsExtensionInfo other) => other is ExtensionInfo;

        public override void PopulateDebugInfo(IDictionary<string, string> debugInfo) => debugInfo["AzureSecureAccess"] = "1";
    }
}
