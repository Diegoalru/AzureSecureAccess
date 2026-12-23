using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.HealthChecks;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using Moq;

namespace AzureSecureAccess.Tests.HealthChecks;

public class KeyVaultExpirationCheckTests
{
    private readonly FixedClock _clock = new();
    private readonly Dictionary<string, DateTimeOffset?> _dates = [];
    private int _reads;

    [Theory]
    [InlineData(null, HealthStatus.Healthy, null)]
    [InlineData(31, HealthStatus.Healthy, null)]
    [InlineData(30, HealthStatus.Degraded, "The secret 'item' expires on 2026-01-31. The certificate 'item' expires on 2026-01-31.")]
    [InlineData(0, HealthStatus.Unhealthy, "The secret 'item' expired on 2026-01-01. The certificate 'item' expired on 2026-01-01.")]
    public async Task Status_DependsOnTheDate(int? days, HealthStatus status, string? description)
    {
        _dates["item"] = days is null ? null : _clock.GetUtcNow().AddDays(days.Value);

        var result = await RunAsync(Create(["item"], ["item"]));

        Assert.Equal(status, result.Status);
        Assert.Equal(description, result.Description);
    }

    [Fact]
    public async Task WorstStatusWins_AndOneFailureDoesNotHideTheRest()
    {
        _dates["soon"] = _clock.GetUtcNow().AddDays(1);

        var result = await RunAsync(Create(["missing", "soon"], []));

        Assert.Equal(HealthStatus.Unhealthy, result.Status);
        Assert.Equal("Could not read secret 'missing'. The secret 'soon' expires on 2026-01-02.", result.Description);
        Assert.IsType<KeyNotFoundException>(result.Exception);
        Assert.DoesNotContain(result.Exception.Message, result.Description);
    }

    [Fact]
    public async Task Dates_AreReadOnceAnHour_ButFailuresAreTriedAgain()
    {
        _dates["ok"] = null;
        var check = Create(["ok"], []);
        for (var i = 0; i < 3; i++)
            await RunAsync(check);
        Assert.Equal(1, _reads);

        _clock.Advance(TimeSpan.FromHours(1));
        _dates.Remove("ok");
        Assert.Equal(HealthStatus.Unhealthy, (await RunAsync(check)).Status);
        _dates["ok"] = null;
        Assert.Equal(HealthStatus.Healthy, (await RunAsync(check)).Status);
        Assert.Equal(3, _reads);
    }

    [Fact]
    public async Task Cancellation_IsNotAFailure()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => RunAsync(Create(["any"], []), cancellation.Token));
    }

    [Fact]
    public async Task Dates_ComeFromKeyVault()
    {
        var date = _clock.GetUtcNow();
        var secret = new KeyVaultSecret("name", "value") { Properties = { ExpiresOn = date } };
        var secrets = new Mock<SecretClient>();
        secrets.Setup(c => c.GetSecretAsync("name", null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(secret, Mock.Of<Response>()));
        var certificates = new Mock<CertificateClient>();
        certificates.Setup(c => c.GetCertificateAsync("name", It.IsAny<CancellationToken>()))
            .ReturnsAsync(Response.FromValue(CertificateModelFactory.KeyVaultCertificateWithPolicy(
                CertificateModelFactory.CertificateProperties(expiresOn: date), null, null, null, null), Mock.Of<Response>()));

        Assert.Equal(date, await new KeyVaultSecretProvider(secrets.Object).GetExpirationAsync("name", default));
        Assert.Equal(date, await new KeyVaultCertificateProvider(certificates.Object, secrets.Object).GetExpirationAsync("name", default));
    }

    [Fact]
    public async Task Registration_KeepsTheDatesBetweenChecks_AndDegradesByDefault()
    {
        var services = CreateServices();
        // Takes the place of the one that calls Key Vault.
        services.AddKeyedSingleton("key-vault-expiration", (_, _) => Create(["missing"], []));
        services.AddHealthChecks().AddKeyVaultExpirationCheck(o => { o.KeyVaultName = "vault"; o.SecretNames.Add("missing"); });
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        var report = await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync();

        Assert.Equal(HealthStatus.Degraded, report.Status);
    }

    [Fact]
    public void SeveralVaults_CanBeChecked()
    {
        var services = CreateServices().AddAzureSecureAccess(o => o.KeyVaultName = "shared");
        services.AddHealthChecks()
            .AddKeyVaultExpirationCheck(o => o.SecretNames.Add("a"))
            .AddKeyVaultExpirationCheck(o => { o.VaultUri = new Uri("https://two.vault.azure.cn"); o.CertificateNames.Add("b"); }, "two");
        using var provider = services.BuildServiceProvider();

        var checks = provider.GetRequiredService<IOptions<HealthCheckServiceOptions>>().Value.Registrations
            .Select(r => r.Factory(provider)).ToArray();

        Assert.Equal(2, checks.Distinct().Count());
        Assert.All(checks, check => Assert.IsType<KeyVaultExpirationHealthCheck>(check));
    }

    public static TheoryData<Action<KeyVaultExpirationOptions>, string> WrongOptions => new()
    {
        { o => o.KeyVaultName = "vault", "Set SecretNames or CertificateNames." },
        { o => o.SecretNames.Add("a"), "or call AddAzureSecureAccess" },
        { o => { o.KeyVaultName = "vault"; o.SecretNames.Add(" "); }, "empty names" },
        { o => { o.KeyVaultName = "vault"; o.SecretNames.Add("a"); o.WarningPeriod = TimeSpan.FromDays(-1); }, "WarningPeriod" },
        { o => { o.KeyVaultName = "vault"; o.SecretNames.Add("a"); o.VaultUri = new Uri("https://a.b"); }, "not both" },
        { o => { o.SecretNames.Add("a"); o.VaultUri = new Uri("http://a.b"); }, "https" }
    };

    [Theory]
    [MemberData(nameof(WrongOptions), DisableDiscoveryEnumeration = true)]
    public void WrongOptions_SayWhatToFix(Action<KeyVaultExpirationOptions> configure, string message)
    {
        var services = CreateServices();
        services.AddHealthChecks().AddKeyVaultExpirationCheck(configure);
        using var provider = services.BuildServiceProvider();

        var error = Assert.ThrowsAny<OptionsValidationException>(() =>
            provider.GetRequiredService<IOptionsMonitor<KeyVaultExpirationOptions>>().Get("key-vault-expiration"));

        Assert.Contains(message, error.Message);
    }

    private static IServiceCollection CreateServices() => new ServiceCollection().AddLogging()
        .AddSingleton(Mock.Of<ICredentialProvider>(c => c.GetCredential() == Mock.Of<TokenCredential>()));

    private KeyVaultExpirationHealthCheck Create(string[] secrets, string[] certificates)
    {
        var options = new KeyVaultExpirationOptions();
        foreach (var name in secrets)
            options.SecretNames.Add(name);
        foreach (var name in certificates)
            options.CertificateNames.Add(name);
        return new KeyVaultExpirationHealthCheck(options, ReadAsync, ReadAsync, _clock);
    }

    private Task<DateTimeOffset?> ReadAsync(string name, CancellationToken cancellationToken)
    {
        _reads++;
        cancellationToken.ThrowIfCancellationRequested();
        return _dates.TryGetValue(name, out var date)
            ? Task.FromResult(date)
            : Task.FromException<DateTimeOffset?>(new KeyNotFoundException("private details"));
    }

    private static Task<HealthCheckResult> RunAsync(IHealthCheck check, CancellationToken cancellationToken = default)
        => check.CheckHealthAsync(new HealthCheckContext
        {
            Registration = new HealthCheckRegistration("test", check, HealthStatus.Unhealthy, null)
        }, cancellationToken);

    private sealed class FixedClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => _now;

        public override long GetTimestamp() => _now.Ticks;

        public void Advance(TimeSpan time) => _now += time;
    }
}
