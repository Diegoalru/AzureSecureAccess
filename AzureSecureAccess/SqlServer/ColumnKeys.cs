using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     A column encryption key wrapped by one master key.
/// </summary>
internal sealed record ColumnKeyValue(
    string Name, string MasterKeyName, string KeyStoreName, string MasterKeyPath, string Algorithm, byte[] WrappedKey)
{
    internal bool IsInKeyVault
        => string.Equals(KeyStoreName, SqlColumnEncryptionAzureKeyVaultProvider.ProviderName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    ///     Returns the plain key. The caller clears it.
    /// </summary>
    internal Task<byte[]> UnwrapAsync(SqlColumnEncryptionKeyStoreProvider keyStore, CancellationToken cancellationToken)
        // The provider only has blocking methods.
        => Task.Run(() => keyStore.DecryptColumnEncryptionKey(MasterKeyPath, Algorithm, WrappedKey), cancellationToken);
}

/// <summary>
///     Reads the encryption keys that a database knows.
/// </summary>
internal static partial class ColumnKeys
{
    internal static async Task<List<ColumnKeyValue>> ReadAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        var command = connection.CreateCommand();
        await using var _ = command.ConfigureAwait(false);
        command.CommandText = """
            SELECT k.name, m.name, m.key_store_provider_name, m.key_path, v.encryption_algorithm_name, v.encrypted_value
            FROM sys.column_encryption_keys k
            JOIN sys.column_encryption_key_values v ON v.column_encryption_key_id = k.column_encryption_key_id
            JOIN sys.column_master_keys m ON m.column_master_key_id = v.column_master_key_id
            ORDER BY k.name, m.name;
            """;
        var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        await using var __ = reader.ConfigureAwait(false);
        var values = new List<ColumnKeyValue>();
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            values.Add(new ColumnKeyValue(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), (byte[])reader.GetValue(5)));
        return values;
    }

    /// <summary>
    ///     Whether it is a name like <c>Table.Column</c> or <c>schema.Table.Column</c>. Any part can be in brackets.
    /// </summary>
    internal static bool IsValidColumn(string? column) => column is not null && ColumnName().IsMatch(column);

    /// <summary>
    ///     Returns null when the column is encrypted.
    /// </summary>
    internal static async Task<string?> FindProblemAsync(SqlConnection connection, string column, CancellationToken cancellationToken)
    {
        // The parameter is a name, so it does not need the extra round trip that looks for encrypted ones.
        var command = new SqlCommand("""
            SELECT encryption_type FROM sys.columns
            WHERE object_id = OBJECT_ID(CONCAT(QUOTENAME(PARSENAME(@column, 3)) + '.', QUOTENAME(PARSENAME(@column, 2))))
                AND name = PARSENAME(@column, 1);
            """, connection, null, SqlCommandColumnEncryptionSetting.Disabled);
        await using var _ = command.ConfigureAwait(false);
        command.Parameters.AddWithValue("@column", column);
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) switch
        {
            null => "The column does not exist, or the user cannot see it.",
            DBNull => "The database stores it WITHOUT encryption.",
            _ => null
        };
    }

    [GeneratedRegex(@"^((\[([^\]]|\]\])+\]|[^\[\].]+)\.){1,2}(\[([^\]]|\]\])+\]|[^\[\].]+)\z")]
    private static partial Regex ColumnName();

    /// <summary>
    ///     Returns null when nothing is missing. SQL Server gives these permissions to every user; Azure SQL does not.
    /// </summary>
    internal static async Task<string?> FindMissingPermissionsAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        var command = connection.CreateCommand();
        await using var _ = command.ConfigureAwait(false);
        command.CommandText = """
            SELECT STRING_AGG(CONCAT('GRANT ', permission, ' TO ', QUOTENAME(USER_NAME()), ';'), ' ')
            FROM (VALUES ('VIEW ANY COLUMN MASTER KEY DEFINITION'), ('VIEW ANY COLUMN ENCRYPTION KEY DEFINITION')) p (permission)
            WHERE HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()), 'DATABASE', permission) = 0;
            """;
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is string grants
            ? $"The user has no permission. Run in the database: {grants}"
            : null;
    }
}
