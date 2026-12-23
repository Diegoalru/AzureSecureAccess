using System.Data;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     A table with an Always Encrypted column, for an empty database.
/// </summary>
internal static class EncryptedTable
{
    public const string Value = "always-encrypted";

    public static async Task CreateAsync(SqlConnection connection, SqlColumnEncryptionKeyStoreProvider provider, string keyPath)
    {
        var wrappedKey = Convert.ToHexString(
            provider.EncryptColumnEncryptionKey(keyPath, "RSA_OAEP", RandomNumberGenerator.GetBytes(32)));
        await ExecuteAsync(connection, $"""
            CREATE COLUMN MASTER KEY CMK WITH (KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT', KEY_PATH = '{keyPath}');
            """);
        await ExecuteAsync(connection, $"""
            CREATE COLUMN ENCRYPTION KEY CEK
            WITH VALUES (COLUMN_MASTER_KEY = CMK, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{wrappedKey});
            """);
        await ExecuteAsync(connection, """
            CREATE TABLE dbo.Demo (
                Id INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
                SecretValue NVARCHAR(100) COLLATE Latin1_General_BIN2 ENCRYPTED WITH (
                    COLUMN_ENCRYPTION_KEY = CEK,
                    ENCRYPTION_TYPE = DETERMINISTIC,
                    ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
            """);
    }

    public static Task DropAsync(SqlConnection connection) => ExecuteAsync(connection, """
        DROP TABLE IF EXISTS dbo.Demo;
        IF EXISTS (SELECT 1 FROM sys.column_encryption_keys WHERE name = 'CEK') DROP COLUMN ENCRYPTION KEY CEK;
        IF EXISTS (SELECT 1 FROM sys.column_master_keys WHERE name = 'CMK') DROP COLUMN MASTER KEY CMK;
        """);

    public static async Task AssertRoundtripAsync(SqlConnection connection)
    {
        await using var insert = connection.CreateCommand();
        insert.CommandText = "INSERT INTO dbo.Demo (SecretValue) VALUES (@value);";
        insert.Parameters.Add(new SqlParameter("@value", SqlDbType.NVarChar, 100) { Value = Value });
        await insert.ExecuteNonQueryAsync();

        Assert.Equal(Value, await ReadAsync(connection));
    }

    public static async Task<object?> ReadAsync(SqlConnection connection)
    {
        await using var select = connection.CreateCommand();
        select.CommandText = "SELECT TOP 1 SecretValue FROM dbo.Demo;";
        return await select.ExecuteScalarAsync();
    }

    public static async Task ExecuteAsync(SqlConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}
