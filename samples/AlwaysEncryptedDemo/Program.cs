using System.Data;
using Azure.Core;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;

var keyStore = new DemoKeyStore();
await DemoDatabase.CreateAsync(keyStore);

var services = new ServiceCollection();

// Demo only: uses a local key instead of Azure Key Vault. Remove this line to use Key Vault.
services.AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => keyStore);

// With Key Vault, call AddAzureSecureAccess and set ConnectionStringSecretName instead.
services.AddSecureSqlConnection(options => options.ConnectionString = DemoDatabase.ConnectionString);

await using var provider = services.BuildServiceProvider();
var database = provider.GetRequiredService<ISecureSqlConnectionFactory>();

await using (var connection = await database.OpenAsync())
{
    // Encrypted columns need parameters: the driver encrypts them before they leave the application.
    await using var insert = connection.CreateCommand();
    insert.CommandText = "INSERT INTO Patients (Name, Diagnosis) VALUES (@name, @diagnosis);";
    insert.Parameters.Add("@name", SqlDbType.NVarChar, 50).Value = "Ana";
    insert.Parameters.Add("@diagnosis", SqlDbType.NVarChar, 100).Value = "Migraine";
    await insert.ExecuteNonQueryAsync();

    Console.WriteLine($"Your application reads:  {await ReadDiagnosisAsync(connection)}");
}

// Anyone else with access to the database, even its administrator, only gets the encrypted bytes.
await using (var connection = new SqlConnection(DemoDatabase.ConnectionString))
{
    await connection.OpenAsync();
    var stored = (byte[])await ReadDiagnosisAsync(connection);
    Console.WriteLine($"SQL Server stores:       0x{Convert.ToHexString(stored)[..40]}...");
}

static async Task<object> ReadDiagnosisAsync(SqlConnection connection)
{
    await using var select = connection.CreateCommand();
    select.CommandText = "SELECT Diagnosis FROM Patients WHERE Name = 'Ana';";
    return (await select.ExecuteScalarAsync())!;
}
