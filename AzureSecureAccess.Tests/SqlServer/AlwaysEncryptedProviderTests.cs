using Azure.Core;
using AzureSecureAccess.SqlServer;
using Moq;

namespace AzureSecureAccess.Tests.SqlServer;

public class AlwaysEncryptedProviderTests
{
    [Fact]
    public void RegisterKeyVaultProvider_CalledTwice_DoesNotThrow()
    {
        // AlwaysEncryptedProvider uses Interlocked.CompareExchange to ensure idempotency.
        // Calling it multiple times with different credentials should not throw.
        var credential1 = new StubTokenCredential();
        var credential2 = new StubTokenCredential();

        // First call registers; second call updates the proxy but skips re-registration.
        // This may already be registered from other tests, but it should still not throw.
        var exception = Record.Exception(() =>
        {
            AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential1);
            AlwaysEncryptedProvider.RegisterKeyVaultProvider(credential2);
        });

        Assert.Null(exception);
    }

    [Fact]
    public void Registration_WhenSqlClientRejectsIt_KeepsFailing()
    {
        // SqlClient's own registry is global and accepts one registration, so the failure is simulated.
        var registration = new AlwaysEncryptedProvider.Registration(_ => throw new InvalidOperationException("twice"));

        for (var i = 0; i < 2; i++)
        {
            var ex = Assert.Throws<InvalidOperationException>(() => registration.Register(new StubTokenCredential()));
            Assert.Equal("twice", ex.InnerException?.Message);
        }
    }

    [Fact]
    public async Task Registration_RegistersOnce_AndUsesTheLatestCredential()
    {
        var registered = new List<TokenCredential>();
        var registration = new AlwaysEncryptedProvider.Registration(registered.Add);
        var latest = new Mock<TokenCredential>();
        latest.Setup(c => c.GetTokenAsync(It.IsAny<TokenRequestContext>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new AccessToken("latest", DateTimeOffset.MaxValue));

        registration.Register(new StubTokenCredential());
        registration.Register(latest.Object);

        var token = await Assert.Single(registered).GetTokenAsync(default, CancellationToken.None);
        Assert.Equal("latest", token.Token);
    }

    [Fact]
    public void RegisterKeyVaultProvider_WithoutCredential_Throws()
        => Assert.Throws<ArgumentNullException>(() => AlwaysEncryptedProvider.RegisterKeyVaultProvider(null!));

    private sealed class StubTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => throw new NotSupportedException("Not used in unit tests.");

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => ValueTask.FromException<AccessToken>(new NotSupportedException("Not used in unit tests."));
    }
}

