using System.Data;
using System.Data.Common;
using System.Linq.Expressions;
using System.Reflection;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.EntityFrameworkCore.Storage.Json;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace AzureSecureAccess.EntityFrameworkCore;

/// <summary>
///     The usual mapping of a column, but its values never leave the application without encryption.
/// </summary>
internal sealed class ForcedEncryptionTypeMapping : RelationalTypeMapping
{
    private readonly RelationalTypeMapping _inner;

    internal ForcedEncryptionTypeMapping(RelationalTypeMapping inner) : this(inner, GetParameters(inner))
    {
    }

    private ForcedEncryptionTypeMapping(RelationalTypeMapping inner, RelationalTypeMappingParameters parameters) : base(parameters)
        => _inner = inner;

    // The public methods that change a mapping are overridden below, so the inner one changes too.
    protected override RelationalTypeMapping Clone(RelationalTypeMappingParameters parameters) => new ForcedEncryptionTypeMapping(_inner, parameters);

    public override RelationalTypeMapping WithStoreTypeAndSize(string storeType, int? size)
        => new ForcedEncryptionTypeMapping(_inner.WithStoreTypeAndSize(storeType, size));

    public override RelationalTypeMapping WithPrecisionAndScale(int? precision, int? scale)
        => new ForcedEncryptionTypeMapping(_inner.WithPrecisionAndScale(precision, scale));

    public override RelationalTypeMapping WithTypeMappingInfo(in RelationalTypeMappingInfo mappingInfo)
        => new ForcedEncryptionTypeMapping(_inner.WithTypeMappingInfo(mappingInfo));

    public override CoreTypeMapping WithComposedConverter(ValueConverter? converter, ValueComparer? comparer = null,
        ValueComparer? keyComparer = null, CoreTypeMapping? elementMapping = null, JsonValueReaderWriter? jsonValueReaderWriter = null)
        => new ForcedEncryptionTypeMapping((RelationalTypeMapping)_inner.WithComposedConverter(
            converter, comparer, keyComparer, elementMapping, jsonValueReaderWriter));

    /// <summary>
    ///     SqlClient refuses to send the value if SQL Server says that it does not need encryption.
    /// </summary>
    public override DbParameter CreateParameter(DbCommand command, string name, object? value, bool? nullable = null,
        ParameterDirection direction = ParameterDirection.Input)
    {
        var parameter = _inner.CreateParameter(command, name, value, nullable, direction);
        ((SqlParameter)parameter).ForceColumnEncryption = true;
        return parameter;
    }

    /// <summary>
    ///     A value written inside the SQL text would reach the server, and its logs, without encryption.
    /// </summary>
    public override string GenerateSqlLiteral(object? value) => value is null ? _inner.GenerateSqlLiteral(value) : throw CreateLiteralException();

    public override string GenerateProviderValueSqlLiteral(object? value)
        => value is null ? _inner.GenerateProviderValueSqlLiteral(value) : throw CreateLiteralException();

    public override MethodInfo GetDataReaderMethod() => _inner.GetDataReaderMethod();

    public override Expression CustomizeDataReaderExpression(Expression expression) => _inner.CustomizeDataReaderExpression(expression);

    // Without the value, which is confidential.
    private static InvalidOperationException CreateLiteralException() => new(
        "An encrypted column was compared with a constant, or has one in HasData() or as its default. It would reach SQL Server " +
        "without encryption. Put the value in a variable, so it is sent as an encrypted parameter.");

    private static RelationalTypeMappingParameters GetParameters(RelationalTypeMapping mapping) => new(
        new CoreTypeMappingParameters(mapping.ClrType, mapping.Converter, mapping.Comparer, mapping.KeyComparer,
            mapping.ProviderValueComparer, elementMapping: mapping.ElementTypeMapping, jsonValueReaderWriter: mapping.JsonValueReaderWriter),
        mapping.StoreType, mapping.StoreTypePostfix, mapping.DbType, mapping.IsUnicode, mapping.Size, mapping.IsFixedLength,
        mapping.Precision, mapping.Scale);
}
