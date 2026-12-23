using System.Security.Cryptography;
using Microsoft.Data.SqlClient;

/// <summary>
///     Creates the encryption keys and the table. In a real project this is done once, e.g. with SSMS or PowerShell.
/// </summary>
internal static class DemoDatabase
{
    private const string Server = "Server=127.0.0.1,14333;User ID=sa;Password=Demo_password!1;TrustServerCertificate=true;";
    private const string KeyPath = "https://demo.vault.azure.net/keys/demo/1";

    public const string ConnectionString = Server + "Database=AlwaysEncryptedDemo;";

    public static async Task CreateAsync(SqlColumnEncryptionKeyStoreProvider keyStore)
    {
        await using (var server = new SqlConnection(Server))
        {
            await server.OpenAsync();
            await ExecuteAsync(server, """
                IF DB_ID('AlwaysEncryptedDemo') IS NOT NULL
                BEGIN
                    ALTER DATABASE AlwaysEncryptedDemo SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
                    DROP DATABASE AlwaysEncryptedDemo;
                END;
                CREATE DATABASE AlwaysEncryptedDemo;
                """);
        }

        // SQL Server only ever stores the column key wrapped by the master key.
        var wrappedKey = Convert.ToHexString(
            keyStore.EncryptColumnEncryptionKey(KeyPath, "RSA_OAEP", RandomNumberGenerator.GetBytes(32)));

        await using var database = new SqlConnection(ConnectionString);
        await database.OpenAsync();
        await ExecuteAsync(database, $"""
            CREATE COLUMN MASTER KEY MasterKey
            WITH (KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT', KEY_PATH = '{KeyPath}');
            """);
        await ExecuteAsync(database, $"""
            CREATE COLUMN ENCRYPTION KEY ColumnKey
            WITH VALUES (COLUMN_MASTER_KEY = MasterKey, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{wrappedKey});
            """);
        await ExecuteAsync(database, """
            CREATE TABLE Patients (
                Name NVARCHAR(50) NOT NULL,
                Diagnosis NVARCHAR(100) ENCRYPTED WITH (
                    COLUMN_ENCRYPTION_KEY = ColumnKey,
                    ENCRYPTION_TYPE = RANDOMIZED,
                    ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
            """);
    }

    private static async Task ExecuteAsync(SqlConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}
