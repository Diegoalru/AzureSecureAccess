using System.Data;
using System.Security.Cryptography;
using Azure.Identity;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class AlwaysEncryptedIntegrationTests(SqlServerTestcontainerFixture fixture)
    : IClassFixture<SqlServerTestcontainerFixture>
{
    [Fact]
    public async Task Roundtrip_EncryptedColumn_UsingAzureKeyVault()
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        if (!settings.ShouldRun)
            throw new Exception($"$XunitDynamicSkip${settings.SkipReason}");

        var credential = new ClientSecretCredential(
            settings.TenantId!,
            settings.ClientId!,
            settings.ClientSecret!);

        AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential);

        var databaseName = $"AE_{Guid.NewGuid():N}";
        var cmkName = $"CMK_{Guid.NewGuid():N}";
        var cekName = $"CEK_{Guid.NewGuid():N}";
        await CreateDatabaseAsync(databaseName);

        try
        {
            await CreateColumnMasterKeyAsync(databaseName, cmkName, settings.KeyId!);
            await CreateColumnEncryptionKeyAsync(databaseName, cmkName, cekName, settings.KeyId!, credential);
            await CreateEncryptedTableAsync(databaseName, cekName);

            await InsertAndReadEncryptedValueAsync(databaseName);
        }
        finally
        {
            if (!settings.KeepDatabase)
            {
                await DropEncryptedTableAsync(databaseName);
                await DropColumnEncryptionKeyAsync(databaseName, cekName);
                await DropColumnMasterKeyAsync(databaseName, cmkName);
                await DropDatabaseAsync(databaseName);
            }
        }
    }

    private async Task CreateDatabaseAsync(string databaseName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"CREATE DATABASE [{databaseName}];";
        await command.ExecuteNonQueryAsync();
    }

    private async Task CreateColumnMasterKeyAsync(string databaseName, string cmkName, string keyId)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
CREATE COLUMN MASTER KEY [{cmkName}]
WITH (
    KEY_STORE_PROVIDER_NAME = 'AZURE_KEY_VAULT',
    KEY_PATH = '{keyId}'
);";
        await command.ExecuteNonQueryAsync();
    }

    private async Task CreateColumnEncryptionKeyAsync(
        string databaseName,
        string cmkName,
        string cekName,
        string keyId,
        ClientSecretCredential credential)
    {
        var cek = new byte[32];
        RandomNumberGenerator.Fill(cek);

        var provider = new SqlColumnEncryptionAzureKeyVaultProvider(credential);
        var encryptedCek = provider.EncryptColumnEncryptionKey(
            keyId,
            "RSA_OAEP",
            cek);

        var hex = ToHex(encryptedCek);

        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
CREATE COLUMN ENCRYPTION KEY [{cekName}]
WITH VALUES (
    COLUMN_MASTER_KEY = [{cmkName}],
    ALGORITHM = 'RSA_OAEP',
    ENCRYPTED_VALUE = 0x{hex}
);";
        await command.ExecuteNonQueryAsync();
    }

    private async Task CreateEncryptedTableAsync(string databaseName, string cekName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
CREATE TABLE dbo.AlwaysEncryptedDemo (
    Id INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    SecretValue NVARCHAR(100) COLLATE Latin1_General_BIN2
        ENCRYPTED WITH (
            COLUMN_ENCRYPTION_KEY = [{cekName}],
            ENCRYPTION_TYPE = DETERMINISTIC,
            ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256'
        ) NOT NULL
);";
        await command.ExecuteNonQueryAsync();
    }

    private async Task DropDatabaseAsync(string databaseName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
IF DB_ID(N'{databaseName}') IS NOT NULL
BEGIN
    ALTER DATABASE [{databaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE [{databaseName}];
END";
        await command.ExecuteNonQueryAsync();
    }

    private async Task InsertAndReadEncryptedValueAsync(string databaseName)
    {
        const string value = "always-encrypted";
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName, true);

        await using (var insert = connection.CreateCommand())
        {
            insert.CommandText = "INSERT INTO dbo.AlwaysEncryptedDemo (SecretValue) VALUES (@value);";
            insert.Parameters.Add(new SqlParameter("@value", SqlDbType.NVarChar, 100) { Value = value });
            await insert.ExecuteNonQueryAsync();
        }

        await using (var select = connection.CreateCommand())
        {
            select.CommandText = "SELECT SecretValue FROM dbo.AlwaysEncryptedDemo WHERE Id = 1;";
            var result = (string?)await select.ExecuteScalarAsync();
            Assert.Equal(value, result);
        }
    }

    private async Task DropEncryptedTableAsync(string databaseName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = @"
IF OBJECT_ID(N'dbo.AlwaysEncryptedDemo', N'U') IS NOT NULL
BEGIN
    DROP TABLE dbo.AlwaysEncryptedDemo;
END";
        await command.ExecuteNonQueryAsync();
    }

    private async Task DropColumnEncryptionKeyAsync(string databaseName, string cekName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
IF EXISTS (SELECT 1 FROM sys.column_encryption_keys WHERE name = N'{cekName}')
BEGIN
    DROP COLUMN ENCRYPTION KEY [{cekName}];
END";
        await command.ExecuteNonQueryAsync();
    }

    private async Task DropColumnMasterKeyAsync(string databaseName, string cmkName)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(databaseName);
        await using var command = connection.CreateCommand();
        command.CommandText = $@"
IF EXISTS (SELECT 1 FROM sys.column_master_keys WHERE name = N'{cmkName}')
BEGIN
    DROP COLUMN MASTER KEY [{cmkName}];
END";
        await command.ExecuteNonQueryAsync();
    }

    private static string ToHex(byte[] data)
    {
        return Convert.ToHexString(data);
    }
}
