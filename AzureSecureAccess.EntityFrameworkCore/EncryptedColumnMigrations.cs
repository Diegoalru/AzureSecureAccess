using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.EntityFrameworkCore.SqlServer.Metadata.Internal;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.EntityFrameworkCore.Update;

namespace AzureSecureAccess.EntityFrameworkCore;

/// <summary>
///     Takes <c>IsEncrypted()</c> from the property to its column, so migrations notice when it changes.
/// </summary>
// There is no public class to extend. The tests run it with every supported version.
#pragma warning disable EF1001
internal sealed class EncryptedColumnAnnotationProvider(RelationalAnnotationProviderDependencies dependencies)
    : SqlServerAnnotationProvider(dependencies)
{
    public override IEnumerable<IAnnotation> For(IColumn column, bool designTime)
    {
        var annotations = base.For(column, designTime);
        var encryption = designTime
            ? column.PropertyMappings.Select(m => m.Property.FindAnnotation(ColumnEncryptionClause.Annotation)?.Value).FirstOrDefault(v => v is not null)
            : null;
        return encryption is null ? annotations : annotations.Append(new Annotation(ColumnEncryptionClause.Annotation, encryption));
    }
}
#pragma warning restore EF1001

/// <summary>
///     What a migration knows about the encryption of a column, as one text: <c>DETERMINISTIC:ColumnEncryptionKey</c>.
/// </summary>
internal sealed record ColumnEncryptionClause(string Type, string KeyName)
{
    internal const string Annotation = "AzureSecureAccess:Encryption";

    internal static ColumnEncryptionClause? Find(IReadOnlyAnnotatable annotatable)
    {
        if (annotatable.FindAnnotation(Annotation)?.Value is not string text)
            return null;
        var parts = text.Split(':', 2);
        // It ends up inside the SQL text.
        return parts is ["DETERMINISTIC" or "RANDOMIZED", { Length: > 0 } key]
            ? new ColumnEncryptionClause(parts[0], key)
            : throw new InvalidOperationException($"The annotation '{Annotation}' has an unknown value: '{text}'.");
    }

    public override string ToString() => $"{Type}:{KeyName}";
}

/// <summary>
///     Writes <c>ENCRYPTED WITH</c> in the columns that migrations create.
/// </summary>
internal sealed class EncryptedColumnMigrationsSqlGenerator(
    MigrationsSqlGeneratorDependencies dependencies, ICommandBatchPreparer commandBatchPreparer)
    : SqlServerMigrationsSqlGenerator(dependencies, commandBatchPreparer)
{
    protected override void ColumnDefinition(string? schema, string table, string name, ColumnOperation operation, IModel? model,
        MigrationCommandListBuilder builder)
    {
        if (ColumnEncryptionClause.Find(operation) is not { } encryption)
        {
            base.ColumnDefinition(schema, table, name, operation, model, builder);
            return;
        }

        // Encrypted columns cannot have a default. Entity Framework Core adds one to every new required column, only for
        // the rows that already exist; SQL Server rejects the column if there are any.
        var (value, sql, type, collation) = (operation.DefaultValue, operation.DefaultValueSql, operation.ColumnType, operation.Collation);
        (operation.DefaultValue, operation.DefaultValueSql, operation.Collation) = (null, null, null);
        // SQL Server wants the encryption between the collation and NOT NULL, so both go with the type.
        operation.ColumnType = (type ?? GetColumnType(schema, table, name, operation, model)) +
            (collation is null ? "" : $" COLLATE {collation}") +
            $" ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = {Dependencies.SqlGenerationHelper.DelimitIdentifier(encryption.KeyName)}, " +
            $"ENCRYPTION_TYPE = {encryption.Type}, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')";
        try
        {
            base.ColumnDefinition(schema, table, name, operation, model, builder);
        }
        finally
        {
            (operation.DefaultValue, operation.DefaultValueSql, operation.ColumnType, operation.Collation) = (value, sql, type, collation);
        }
    }

    protected override void Generate(AlterColumnOperation operation, IModel? model, MigrationCommandListBuilder builder)
    {
        var encryption = ColumnEncryptionClause.Find(operation);
        if (encryption == ColumnEncryptionClause.Find(operation.OldColumn))
        {
            // It would fill the empty rows with it, without encryption. SQL Server says instead that there are some.
            if (encryption is not null)
                (operation.DefaultValue, operation.DefaultValueSql) = (null, null);
            base.Generate(operation, model, builder);
            return;
        }

        // Only a client with the key can encrypt the data, and SQL Server does not have it. If something else already did
        // it there is nothing left to do, and an empty column can be created again.
        var helper = Dependencies.SqlGenerationHelper;
        var tableName = helper.DelimitIdentifier(operation.Table, operation.Schema);
        var column = helper.DelimitIdentifier(operation.Name);
        var text = Dependencies.TypeMappingSource.GetMapping(typeof(string));
        var expected = encryption is null
            ? "c.encryption_type IS NULL"
            : $"c.encryption_type_desc = '{encryption.Type}' AND k.name = {text.GenerateSqlLiteral(encryption.KeyName)}";
        var error = $"Column {tableName}.{column} must be {(encryption is null ? "decrypted" : "encrypted")} before this migration, because the table has data. " +
                    "See https://github.com/Diegoalru/AzureSecureAccess/blob/master/docs/encrypt-existing-data.md";

        var indexes = model?.GetRelationalModel().FindTable(operation.Table, operation.Schema)?.FindColumn(operation.Name) is { } target
            ? GetIndexesToRebuild(target, operation).ToList()
            : [];

        builder.AppendLine($"IF NOT EXISTS (SELECT 1 FROM sys.columns c LEFT JOIN sys.column_encryption_keys k ON k.column_encryption_key_id = c.column_encryption_key_id")
            .AppendLine($"    WHERE c.object_id = OBJECT_ID({text.GenerateSqlLiteral(tableName)}) AND c.name = {text.GenerateSqlLiteral(operation.Name)} AND {expected})")
            .AppendLine("BEGIN")
            .AppendLine($"    IF EXISTS (SELECT 1 FROM {tableName})")
            .AppendLine($"        THROW 50000, {text.GenerateSqlLiteral(error)}, 1;");
        DropIndexes(indexes, builder);
        DropDefaultConstraint(operation.Schema, operation.Table, operation.Name, null, builder);
        builder.AppendLine($"    ALTER TABLE {tableName} DROP COLUMN {column};")
            .Append($"    ALTER TABLE {tableName} ADD ");
        ColumnDefinition(operation.Schema, operation.Table, operation.Name, operation, model, builder);
        builder.AppendLine(helper.StatementTerminator);
        CreateIndexes(indexes, builder);
        builder.AppendLine("END;").EndCommand();
    }
}
