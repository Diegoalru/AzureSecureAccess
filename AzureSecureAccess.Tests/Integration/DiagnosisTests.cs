using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace AzureSecureAccess.Tests.Integration;

[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class DiagnosisTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string KeyPath = "https://vault.vault.azure.net/keys/local/1";
    private const string Password = "App_password!1";

    private readonly LocalVault _vault = new(KeyPath);
    private readonly string _name = $"diagnosis_{Guid.NewGuid():N}";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WhenEverythingWorks_Succeeds(bool useBuilder)
    {
        await CreateDatabaseAsync();

        var diagnosis = await DiagnoseAsync(_vault, useBuilder);

        Assert.True(diagnosis.Succeeded, diagnosis.ToString());
        Assert.Equal(5, diagnosis.Checks.Count);
    }

    [Fact]
    public async Task WithoutTheDefaultPermissions_GivesTheStatementsThatFixIt()
    {
        await CreateDatabaseAsync();
        // As in Azure SQL, which does not give them to every user.
        await ExecuteAsync("""
            REVOKE VIEW ANY COLUMN MASTER KEY DEFINITION TO public;
            REVOKE VIEW ANY COLUMN ENCRYPTION KEY DEFINITION TO public;
            """);

        var problem = Assert.Single((await DiagnoseAsync(_vault)).Checks, check => !check.Succeeded).Problem!;
        await ExecuteAsync(problem[problem.IndexOf("GRANT", StringComparison.Ordinal)..]);

        var diagnosis = await DiagnoseAsync(_vault);
        Assert.True(diagnosis.Succeeded, diagnosis.ToString());
    }

    [Fact]
    public async Task WithoutAccessToTheKey_NamesIt()
    {
        await CreateDatabaseAsync();

        var failed = Assert.Single((await DiagnoseAsync(new LocalVault())).Checks, check => !check.Succeeded);

        Assert.Contains("CEK", failed.Name);
        Assert.Contains(KeyPath, failed.Problem);
        Assert.Contains("No access to", failed.Problem);
    }

    [Fact]
    public async Task WithTheWrongPassword_ReportsTheLoginWithoutRevealingIt()
    {
        await CreateDatabaseAsync();

        var diagnosis = await DiagnoseAsync(_vault, password: "Wrong_password!9");

        var failed = Assert.Single(diagnosis.Checks);
        Assert.False(failed.Succeeded);
        Assert.Contains("Login failed", failed.Problem);
        Assert.DoesNotContain("Wrong_password!9", diagnosis.ToString());
    }

    [Fact]
    public async Task WithAlwaysEncryptedOff_SaysSo()
    {
        await CreateDatabaseAsync();

        var failed = Assert.Single((await DiagnoseAsync(_vault, enable: false)).Checks, check => !check.Succeeded);

        Assert.Contains("It is off", failed.Problem);
    }

    [Fact]
    public async Task UnsafeSettings_AreWarningsThatDoNotFail()
    {
        await CreateDatabaseAsync();

        var diagnosis = await DiagnoseAsync(_vault);

        var warning = Assert.Single(diagnosis.Checks, check => check.Warning is not null).Warning;
        Assert.Contains("TrustServerCertificate", warning);
        Assert.DoesNotContain("Persist Security Info", warning);
        Assert.Contains("WARNING The connection settings", diagnosis.ToString());
        Assert.True(diagnosis.Succeeded);
    }

    [Theory]
    [InlineData("Demo.SecretValue", null)]
    [InlineData("dbo.Demo.SecretValue", null)]
    [InlineData("[dbo].[Demo].[SecretValue]", null)]
    [InlineData("[odd.name].[Plain ]]Value]", "WITHOUT encryption")]
    [InlineData("Demo.Id", "WITHOUT encryption")]
    [InlineData("Demo.Missing", "does not exist")]
    [InlineData("other.Demo.SecretValue", "does not exist")]
    public async Task EncryptedColumns_AreCheckedInTheDatabase(string column, string? problem)
    {
        await CreateDatabaseAsync();
        await ExecuteAsync("CREATE TABLE [odd.name] ([Plain ]]Value] INT);");

        var diagnosis = await CreateBuilder(_vault, Password, enable: true).WithEncryptedColumns(column).DiagnoseAsync();

        var check = Assert.Single(diagnosis.Checks, check => check.Name.Contains(column));
        if (problem is null)
            Assert.Null(check.Problem);
        else
            Assert.Contains(problem, check.Problem);
    }

    [Theory]
    [InlineData("vault", true)]
    [InlineData("other", false)]
    public async Task TrustedKeyVaults_DecideWhichKeysAreUsed(string trusted, bool works)
    {
        await CreateDatabaseAsync();
        await using (var admin = new SqlConnection(fixture.Container.GetConnectionString()))
        {
            await admin.OpenAsync();
            await admin.ChangeDatabaseAsync(_name);
            await EncryptedTable.ExecuteAsync(admin, $"ALTER ROLE db_datawriter ADD MEMBER [{_name}];");
        }
        await using var services = new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => _vault)
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = CreateConnectionString(Password);
                o.TrustedKeyVaults.Add(trusted);
                o.EncryptedColumns.Add("Demo.SecretValue");
            })
            .BuildServiceProvider();
        var connections = services.GetRequiredService<ISecureSqlConnectionFactory>();

        var diagnosis = await connections.DiagnoseAsync();
        Assert.Equal(works, diagnosis.Succeeded);
        await using var connection = await connections.OpenAsync();
        if (works)
        {
            await EncryptedTable.AssertRoundtripAsync(connection);
            return;
        }

        Assert.Contains("not in a trusted Key Vault", diagnosis.ToString());
        var error = await Assert.ThrowsAnyAsync<Exception>(() => EncryptedTable.AssertRoundtripAsync(connection));
        Assert.Contains("not in a trusted Key Vault", error.ToString());
    }

    [Fact]
    public async Task WhenCancelled_Throws()
        => await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateBuilder(_vault, Password, enable: true)
            .DiagnoseAsync(new CancellationToken(canceled: true)));

    private async Task<SqlConnectionDiagnosis> DiagnoseAsync(
        LocalVault vault, bool useBuilder = true, string password = Password, bool enable = true)
    {
        if (useBuilder)
            return await CreateBuilder(vault, password, enable).DiagnoseAsync();

        await using var services = new ServiceCollection()
            .AddSingleton<Func<TokenCredential, SqlColumnEncryptionKeyStoreProvider>>(_ => vault)
            .AddSecureSqlConnection(o => o.ConnectionString = CreateConnectionString(password))
            .BuildServiceProvider();
        return await services.GetRequiredService<ISecureSqlConnectionFactory>().DiagnoseAsync();
    }

    private SecureConnectionBuilder CreateBuilder(LocalVault vault, string password, bool enable)
    {
        var builder = new SecureConnectionBuilder { KeyStoreProviderFactory = _ => vault }
            .WithCredential(Mock.Of<ICredentialProvider>(c => c.GetCredential() == Mock.Of<TokenCredential>()))
            .WithConnectionString(CreateConnectionString(password));
        return enable ? builder.WithAlwaysEncrypted() : builder;
    }

    private string CreateConnectionString(string password) => new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
    {
        InitialCatalog = _name,
        UserID = _name,
        Password = password,
        TrustServerCertificate = true
    }.ConnectionString;

    private async Task CreateDatabaseAsync()
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await EncryptedTable.ExecuteAsync(connection, $"CREATE DATABASE [{_name}]; CREATE LOGIN [{_name}] WITH PASSWORD = '{Password}';");
        await connection.ChangeDatabaseAsync(_name);
        await EncryptedTable.ExecuteAsync(connection, $"CREATE USER [{_name}]; ALTER ROLE db_datareader ADD MEMBER [{_name}];");
        await EncryptedTable.CreateAsync(connection, _vault, KeyPath);
    }

    private async Task ExecuteAsync(string sql)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync(_name);
        await EncryptedTable.ExecuteAsync(connection, sql);
    }
}
