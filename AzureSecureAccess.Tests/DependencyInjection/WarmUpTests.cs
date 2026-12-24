using System.Diagnostics;
using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Moq;

namespace AzureSecureAccess.Tests.DependencyInjection;

public class WarmUpTests
{
    private readonly Mock<ISecretReader> _vault = new();

    [Fact]
    public async Task OnlyPreparesTheConnectionsThatAskForIt_EvenIfTheyFail()
    {
        _vault.Setup(r => r.GetSecretValueAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("down"));
        await using var services = CreateServices()
            .AddSecureSqlConnection(o => { o.ConnectionStringSecretName = "default"; o.WarmUpOnStart = true; })
            .AddSecureSqlConnection("a", o => { o.ConnectionStringSecretName = "a"; o.WarmUpOnStart = true; })
            .AddSecureSqlConnection("a", _ => { })
            .AddSecureSqlConnection("b", o => o.ConnectionStringSecretName = "b")
            .BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        await Assert.Single(services.GetServices<IHostedService>()).StartAsync(CancellationToken.None);

        Assert.Equal(["a", "default"], _vault.Invocations.Select(i => i.Arguments[0] as string).Order());
    }

    [Fact]
    public async Task ASlowStart_HasALimit()
    {
        _vault.Setup(r => r.GetSecretValueAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            // Neither asynchronous nor cancelable, like some sign-ins.
            .Returns(() => { Thread.Sleep(5000); return Task.FromResult(""); });
        await using var services = CreateServices()
            .AddSecureSqlConnection(o => { o.ConnectionStringSecretName = "sql"; o.WarmUpOnStart = true; })
            .BuildServiceProvider();
        var service = new SecureSqlWarmUpService(services, services.GetServices<SecureSqlRegistration>()) { Timeout = TimeSpan.FromMilliseconds(100) };

        var watch = Stopwatch.StartNew();
        await service.StartAsync(CancellationToken.None);

        Assert.InRange(watch.Elapsed.TotalSeconds, 0, 4);
    }

    [Theory]
    [InlineData(-1, true, false)]
    [InlineData(1, false, false)]
    [InlineData(1, true, true)]
    public void OutageDuration_IsValidatedAndReachesEveryCache(int hours, bool enableCaching, bool valid)
    {
        using var services = new ServiceCollection()
            .AddSingleton(Mock.Of<ICredentialProvider>(c => c.GetCredential() == Mock.Of<TokenCredential>()))
            .AddAzureSecureAccess(o =>
            {
                o.KeyVaultName = "vault";
                o.EnableSecretCaching = enableCaching;
                o.SecretCacheOutageDuration = TimeSpan.FromHours(hours);
            })
            .AddSecureSqlConnection(o => { o.ConnectionStringSecretName = "sql"; o.KeyVaultName = "own"; })
            .BuildServiceProvider();

        if (!valid)
        {
            Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<ISecretReader>());
            return;
        }

        services.GetRequiredService<ISecureSqlConnectionFactory>();
        var own = services.GetRequiredService<VaultSecretReaders>().Get(new Uri("https://own.vault.azure.net/"));
        Assert.All([services.GetRequiredService<ISecretReader>(), own],
            reader => Assert.Equal(TimeSpan.FromHours(hours), Assert.IsType<CachedSecretProvider>(reader).OutageDuration));
    }

    private IServiceCollection CreateServices() => new ServiceCollection()
        .AddSingleton(_vault.Object)
        .AddSingleton(Mock.Of<ICredentialProvider>(c => c.GetCredential() == Mock.Of<TokenCredential>()));
}
