using Azure;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Needs Docker but no Azure resources: Key Vault is replaced by a stub reader.
/// </summary>
[Trait("Category", "SqlServerIntegration")]
[Collection("SqlServerIntegration")]
public class PasswordRotationTests(SqlServerTestcontainerFixture fixture) : IClassFixture<SqlServerTestcontainerFixture>
{
    private const string OldPassword = "Old_password!1";
    private const string NewPassword = "New_password!2";

    private readonly string _login = $"app_{Guid.NewGuid():N}";
    private readonly Mock<ISecretReader> _vault = new();
    private readonly ManualClock _clock = new();

    [Fact]
    public async Task OpenAsync_AfterRotation_UsesTheNewPassword()
    {
        await ExecuteAsync($"CREATE LOGIN [{_login}] WITH PASSWORD = '{OldPassword}';");
        SetSecret(OldPassword);
        await using var services = CreateServices();
        var factory = services.GetRequiredService<ISecureSqlConnectionFactory>();
        await using (await factory.OpenAsync()) { }

        await RotateAsync();
        SetSecret(NewPassword);

        await using (await factory.OpenAsync()) { }
        await using (await factory.OpenAsync()) { }
        VerifyReads(2);
    }

    [Fact]
    public async Task OpenAsync_WhenTheSecretIsStillWrong_ReportsTheLoginErrorWithoutFloodingKeyVault()
    {
        await ExecuteAsync($"CREATE LOGIN [{_login}] WITH PASSWORD = '{OldPassword}';");
        SetSecret(OldPassword);
        await using var services = CreateServices();
        var factory = services.GetRequiredService<ISecureSqlConnectionFactory>();
        await using (await factory.OpenAsync()) { }

        await RotateAsync();

        for (var i = 0; i < 3; i++)
            Assert.Equal(18456, (await Assert.ThrowsAsync<SqlException>(() => factory.OpenAsync())).Number);
        VerifyReads(2);
    }

    [Fact]
    public async Task OpenAsync_WhenKeyVaultFailsDuringTheRefresh_ReportsTheLoginError()
    {
        await ExecuteAsync($"CREATE LOGIN [{_login}] WITH PASSWORD = '{OldPassword}';");
        SetSecret(OldPassword);
        await using var services = CreateServices();
        var factory = services.GetRequiredService<ISecureSqlConnectionFactory>();
        await using (await factory.OpenAsync()) { }

        await RotateAsync();
        _vault.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()))
            .ThrowsAsync(new KeyVaultOperationException("down", new RequestFailedException(503, "down")));

        await Assert.ThrowsAsync<SqlException>(() => factory.OpenAsync());
    }

    private ServiceProvider CreateServices() => new ServiceCollection()
        .AddSingleton<ISecretReader>(new CachedSecretProvider(_vault.Object) { Clock = _clock })
        .AddSecureSqlConnection(o => o.ConnectionStringSecretName = "sql")
        .BuildServiceProvider();

    private void SetSecret(string password)
    {
        var connectionString = new SqlConnectionStringBuilder(fixture.Container.GetConnectionString())
        {
            UserID = _login,
            Password = password,
            TrustServerCertificate = true
        }.ConnectionString;
        _vault.Setup(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>())).ReturnsAsync(connectionString);
    }

    private void VerifyReads(int count)
        => _vault.Verify(r => r.GetSecretValueAsync("sql", It.IsAny<CancellationToken>()), Times.Exactly(count));

    private async Task RotateAsync()
    {
        // Pooled connections stay logged in, so they would hide the change.
        SqlConnection.ClearAllPools();
        await ExecuteAsync($"ALTER LOGIN [{_login}] WITH PASSWORD = '{NewPassword}';");
        _clock.Advance(TimeSpan.FromMinutes(1));
    }

    private async Task ExecuteAsync(string sql)
    {
        await using var connection = await fixture.CreateOpenConnectionAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}
