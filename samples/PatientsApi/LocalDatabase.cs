using System.Security.Cryptography;
using Azure.Core;
using Microsoft.Data.SqlClient;

/// <summary>
///     Lets the sample run without an Azure account: SQL Server in Docker, and a key in memory instead of Key Vault.
///     Your application does not need this file.
/// </summary>
internal static class LocalDatabase
{
    private const string Server = "Server=127.0.0.1,14333;User ID=sa;Password=Demo_password!1;TrustServerCertificate=true;";
    private const string ConnectionString = Server + "Database=PatientsApi;";
    private const string KeyPath = "https://local.vault.azure.net/keys/local/1";

    public static async Task UseLocalDatabaseAsync(this WebApplicationBuilder builder)
    {
        var keyStore = new LocalKeyStore();
        await CreateAsync(keyStore);

        builder.Services.AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => keyStore);
        builder.Configuration["Database:ConnectionString"] = ConnectionString;
    }

    // Starts from an empty database every time, because the key is lost when the program ends.
    private static async Task CreateAsync(LocalKeyStore keyStore)
    {
        await ExecuteAsync(Server, """
            IF DB_ID('PatientsApi') IS NOT NULL
            BEGIN
                ALTER DATABASE PatientsApi SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
                DROP DATABASE PatientsApi;
            END;
            CREATE DATABASE PatientsApi;
            """);

        // With Key Vault, AlwaysEncryptedKeys.CreateScript writes this script.
        var wrappedKey = keyStore.EncryptColumnEncryptionKey(KeyPath, "RSA_OAEP", RandomNumberGenerator.GetBytes(32));
        await ExecuteAsync(ConnectionString, $"""
            CREATE COLUMN MASTER KEY ColumnMasterKey
            WITH (KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT', KEY_PATH = '{KeyPath}');
            CREATE COLUMN ENCRYPTION KEY ColumnEncryptionKey
            WITH VALUES (
                COLUMN_MASTER_KEY = ColumnMasterKey,
                ALGORITHM = 'RSA_OAEP',
                ENCRYPTED_VALUE = 0x{Convert.ToHexString(wrappedKey)});
            """);

        using var schema = new StreamReader(typeof(LocalDatabase).Assembly.GetManifestResourceStream("schema.sql")!);
        await ExecuteAsync(ConnectionString, await schema.ReadToEndAsync());
    }

    private static async Task ExecuteAsync(string connectionString, string sql)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    private sealed class LocalKeyStore : SqlColumnEncryptionKeyStoreProvider
    {
        private readonly RSA _masterKey = RSA.Create(2048);

        public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
            => _masterKey.Encrypt(columnEncryptionKey, RSAEncryptionPadding.OaepSHA256);

        public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
            => _masterKey.Decrypt(encryptedColumnEncryptionKey, RSAEncryptionPadding.OaepSHA256);
    }
}
