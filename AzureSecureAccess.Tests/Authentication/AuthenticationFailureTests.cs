using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Certificates;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using Moq;
using Polly;

namespace AzureSecureAccess.Tests.Authentication;

public class AuthenticationFailureTests
{
    private static readonly CredentialUnavailableException Failure = new("no credential");

    [Fact]
    public async Task Secrets_ThrowKeyVaultAuthenticationException()
    {
        var client = new Mock<SecretClient>();
        client.Setup(c => c.GetSecretAsync("s", null, It.IsAny<CancellationToken>())).ThrowsAsync(Failure);
        var provider = new KeyVaultSecretProvider(client.Object, ResiliencePipeline.Empty);

        AssertMapped(await Assert.ThrowsAsync<KeyVaultAuthenticationException>(() => provider.GetSecretValueAsync("s")));
    }

    [Fact]
    public async Task Certificates_ThrowKeyVaultAuthenticationException()
    {
        var client = new Mock<CertificateClient>();
        client.Setup(c => c.GetCertificateAsync("c", It.IsAny<CancellationToken>())).ThrowsAsync(Failure);
        var provider = new KeyVaultCertificateProvider(client.Object, Mock.Of<SecretClient>(), ResiliencePipeline.Empty);

        AssertMapped(await Assert.ThrowsAsync<KeyVaultAuthenticationException>(() => provider.GetCertificateAsync("c")));
        AssertMapped(await Assert.ThrowsAsync<KeyVaultAuthenticationException>(() => provider.GetCertificateMetadataAsync("c")));
    }

    private static void AssertMapped(KeyVaultAuthenticationException ex)
    {
        Assert.True(ex.IsFatal);
        Assert.Same(Failure, ex.InnerException);
    }
}
