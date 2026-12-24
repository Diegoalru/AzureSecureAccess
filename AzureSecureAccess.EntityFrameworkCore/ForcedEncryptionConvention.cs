using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;
using Microsoft.EntityFrameworkCore.Metadata.Conventions.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.EntityFrameworkCore;

/// <summary>
///     Applies <c>RequireEncryption()</c> once the model is complete, when the type of each column is known.
/// </summary>
internal sealed class ForcedEncryptionConvention(IRelationalTypeMappingSource mappings) : IModelFinalizingConvention
{
    internal const string Annotation = "AzureSecureAccess:RequireEncryption";

    public void ProcessModelFinalizing(IConventionModelBuilder modelBuilder, IConventionContext<IConventionModelBuilder> context)
    {
        foreach (var property in modelBuilder.Metadata.GetEntityTypes().SelectMany(GetProperties))
        {
            if (property.FindAnnotation(Annotation)?.Value is not true)
                continue;
            if (property.DeclaringType.IsMappedToJson())
                throw new InvalidOperationException($"Property '{property.DeclaringType.DisplayName()}.{property.Name}' cannot use " +
                    "RequireEncryption(): it is stored inside a JSON column.");

            var mapping = (RelationalTypeMapping?)property.FindTypeMapping() ?? mappings.FindMapping((IProperty)property)
                ?? throw new InvalidOperationException($"Property '{property.DeclaringType.DisplayName()}.{property.Name}' has no column type.");
            property.SetTypeMapping(new ForcedEncryptionTypeMapping(mapping));
        }
    }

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
        => new EntityFrameworkRelationalServicesBuilder(services).TryAdd<IConventionSetPlugin, ForcedEncryptionConventionPlugin>();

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
