using AzureSecureAccess.Authentication;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;
using Microsoft.Extensions.DependencyInjection;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Signs in to a real Azure SQL database with Microsoft Entra ID. Needs no Docker.
/// </summary>
[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class AzureSqlTests
{
    public static string? Server => Environment.GetEnvironmentVariable("AZURE_SQL_SERVER");
    public static string? Database => Environment.GetEnvironmentVariable("AZURE_SQL_DATABASE");

    public static bool IsConfigured =>
        IntegrationTestSettings.GetSkipReason() is null && !string.IsNullOrEmpty(Server) && !string.IsNullOrEmpty(Database);

    [Fact(Skip = "Set AZURE_SQL_SERVER and AZURE_SQL_DATABASE, besides the other Azure settings.", SkipUnless = nameof(IsConfigured))]
    public async Task Factory_SignsInWithEntraId_AndDecrypts()
    {
        var settings = IntegrationTestSettings.LoadFromEnvironment();
        var credentials = new ClientSecretCredentialProvider(settings.TenantId!, settings.ClientId!, settings.ClientSecret!);
        await using var services = new ServiceCollection()
            .AddSingleton<ICredentialProvider>(credentials)
            .AddAzureSecureAccess(o => o.KeyVaultName = settings.KeyVaultName)
            .AddSecureSqlConnection("principal", o => o.ConnectionStringSecretName = "test-sql-principal")
            .AddSecureSqlConnection("default", o => o.ConnectionStringSecretName = "test-sql-default")
            .AddSecureSqlConnection("own-vault", o =>
            {
                o.ConnectionStringSecretName = "test-sql-default";
                o.KeyVaultName = settings.KeyVaultName;
            })
            .BuildServiceProvider();
        var secrets = services.GetRequiredService<ISecretManager>();
        await secrets.SetSecretValueAsync("test-sql-principal", CreateConnectionString(
            SqlAuthenticationMethod.ActiveDirectoryServicePrincipal, settings.ClientId, settings.ClientSecret));
        // Finds the identity on its own, here in the AZURE_* variables, so the connection string holds no password.
        await secrets.SetSecretValueAsync("test-sql-default", CreateConnectionString(SqlAuthenticationMethod.ActiveDirectoryDefault));

        await using var principal = await services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("principal").OpenAsync();
        await using var byDefault = await services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("default").OpenAsync();
        await using var ownVault = await services.GetRequiredKeyedService<ISecureSqlConnectionFactory>("own-vault").OpenAsync();
        await EncryptedTable.DropAsync(principal);
        // Once: SqlClient remembers the key of a query, so a table recreated with another key fails for a while.
        await EncryptedTable.CreateAsync(
            principal, new SqlColumnEncryptionAzureKeyVaultProvider(credentials.GetCredential()), settings.KeyId!);
        try
        {
            await EncryptedTable.AssertRoundtripAsync(principal);
            await EncryptedTable.AssertRoundtripAsync(byDefault);
            await EncryptedTable.AssertRoundtripAsync(ownVault);
        }
        finally
        {
            await EncryptedTable.DropAsync(principal);
        }
    }

    private static string CreateConnectionString(SqlAuthenticationMethod method, string? user = null, string? password = null)
    {
        var builder = new SqlConnectionStringBuilder
        {
            DataSource = Server,
            InitialCatalog = Database,
            Authentication = method,
            ConnectTimeout = 60
        };
        if (user is not null)
        {
            builder.UserID = user;
            builder.Password = password;
        }

        return builder.ConnectionString;
    }
}
