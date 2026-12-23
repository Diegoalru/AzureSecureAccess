using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;

namespace AzureSecureAccess.Tests.DependencyInjection;

public class AddAzureSecureAccessTests
{
    private static readonly ServiceProviderOptions Strict = new() { ValidateOnBuild = true, ValidateScopes = true };

    [Fact]
    public void RegistersProvidersAsSingletons_WithCachingByDefault()
    {
        using var services = new ServiceCollection()
            .AddAzureSecureAccess(o => o.KeyVaultName = "vault")
            .BuildServiceProvider(Strict);

        Assert.IsType<CachedSecretProvider>(services.GetRequiredService<ISecretReader>());
        Assert.Same(services.GetRequiredService<ISecretReader>(), services.GetRequiredService<ISecretReader>());
        Assert.IsType<KeyVaultSecretProvider>(services.GetRequiredService<ISecretManager>());
        Assert.IsType<KeyVaultCertificateProvider>(services.GetRequiredService<ICertificateProvider>());
        Assert.IsType<DefaultCredentialProvider>(services.GetRequiredService<ICredentialProvider>());
    }

    [Fact]
    public void WithCachingDisabled_ReaderIsTheKeyVaultProvider()
    {
        using var services = new ServiceCollection()
            .AddAzureSecureAccess(o =>
            {
                o.VaultUri = new Uri("https://vault.vault.azure.cn/");
                o.EnableSecretCaching = false;
            })
            .BuildServiceProvider(Strict);

        Assert.Same(services.GetRequiredService<ISecretManager>(), services.GetRequiredService<ISecretReader>());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UsesRegisteredCredentialProviderOnce(bool registerBefore)
    {
        var credentials = new Mock<ICredentialProvider>();
        credentials.Setup(c => c.GetCredential()).Returns(Mock.Of<TokenCredential>());
        var collection = new ServiceCollection();
        if (registerBefore) collection.AddSingleton(credentials.Object);
        collection.AddAzureSecureAccess(o => o.KeyVaultName = "vault");
        if (!registerBefore) collection.AddSingleton(credentials.Object);
        using var services = collection.BuildServiceProvider(Strict);

        services.GetRequiredService<ISecretReader>();
        services.GetRequiredService<ICertificateProvider>();

        credentials.Verify(c => c.GetCredential(), Times.Once);
    }

    [Theory]
    [InlineData(null, null, 45)]
    [InlineData("vault", "https://vault.vault.azure.net/", 45)]
    [InlineData(null, "http://vault.vault.azure.net/", 45)]
    [InlineData("vault", null, 0)]
    public void InvalidOptions_FailWithValidationError(string? name, string? uri, int cacheMinutes)
    {
        using var services = new ServiceCollection()
            .AddAzureSecureAccess(o =>
            {
                o.KeyVaultName = name;
                o.VaultUri = uri is null ? null : new Uri(uri);
                o.SecretCacheDuration = TimeSpan.FromMinutes(cacheMinutes);
            })
            .BuildServiceProvider(Strict);

        Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<ISecretReader>());
    }
}
