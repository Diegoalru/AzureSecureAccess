using Azure.Core;
using AzureSecureAccess.SqlServer;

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

    private sealed class StubTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => throw new NotSupportedException("Not used in unit tests.");

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => ValueTask.FromException<AccessToken>(new NotSupportedException("Not used in unit tests."));
    }
}

