using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;

namespace AzureSecureAccess.Tests.Integration;

[CollectionDefinition("SqlServerIntegration", DisableParallelization = true)]
public sealed class SqlServerIntegrationCollection;

public sealed class SqlServerTestcontainerFixture : IAsyncLifetime
{
    private const string SaPassword = "Your_strong_Password!1";

    public MsSqlContainer Container { get; } = new MsSqlBuilder()
        .WithImage("mcr.microsoft.com/mssql/server:2022-latest")
        .WithPassword(SaPassword)
        .Build();

    public async Task InitializeAsync()
    {
        await Container.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await Container.DisposeAsync();
    }

    public async Task<SqlConnection> CreateOpenConnectionAsync(string? database = null,
        bool enableAlwaysEncrypted = false)
    {
        var builder = new SqlConnectionStringBuilder(Container.GetConnectionString())
        {
            TrustServerCertificate = true,
            Encrypt = false
        };

        if (!string.IsNullOrWhiteSpace(database))
            builder.InitialCatalog = database;

        if (enableAlwaysEncrypted)
            builder.ColumnEncryptionSetting = SqlConnectionColumnEncryptionSetting.Enabled;

        var connection = new SqlConnection(builder.ConnectionString);
        await connection.OpenAsync();
        return connection;
    }
}