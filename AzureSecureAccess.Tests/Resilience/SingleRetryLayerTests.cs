using System.Net;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Resilience;
using AzureSecureAccess.Secrets;

namespace AzureSecureAccess.Tests.Resilience;

/// <summary>
///     Runs the real SDK client over a fake transport to count the HTTP requests actually sent.
/// </summary>
public class SingleRetryLayerTests
{
    private const int ExpectedRequests = 4; // 1 attempt + 3 retries

    [Fact]
    public async Task ServerErrors_AreRetriedByOneLayerOnly()
    {
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        await Assert.ThrowsAsync<KeyVaultOperationException>(() => CreateProvider(handler).GetSecretValueAsync("s"));

        Assert.Equal(ExpectedRequests, handler.Requests);
    }

    [Fact]
    public async Task NetworkFailures_AreRetriedAndMapped()
    {
        var handler = new FakeHandler(_ => throw new HttpRequestException("down"));

        await Assert.ThrowsAsync<KeyVaultOperationException>(() => CreateProvider(handler).GetSecretValueAsync("s"));

        Assert.Equal(ExpectedRequests, handler.Requests);
    }

    [Fact]
    public async Task NetworkTimeouts_AreRetried()
    {
        var handler = new FakeHandler(_ => throw new TaskCanceledException("timeout"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => CreateProvider(handler).GetSecretValueAsync("s"));

        Assert.Equal(ExpectedRequests, handler.Requests);
    }

    [Fact]
    public async Task RetryAfterHeader_IsHonoured()
    {
        var times = new List<long>();
        var handler = new FakeHandler(request =>
        {
            times.Add(Environment.TickCount64);
            if (request > 1)
                return new HttpResponseMessage(HttpStatusCode.NotFound);

            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.Add("Retry-After", "1");
            return response;
        });

        await Assert.ThrowsAsync<KeyVaultSecretNotFoundException>(() => CreateProvider(handler).GetSecretValueAsync("s"));

        Assert.Equal(2, times.Count);
        Assert.True(times[1] - times[0] >= 900, $"Retried after {times[1] - times[0]} ms.");
    }

    [Fact]
    public async Task CallerCancellation_StopsRetrying()
    {
        using var cts = new CancellationTokenSource();
        var handler = new FakeHandler(_ =>
        {
            cts.Cancel();
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => CreateProvider(handler).GetSecretValueAsync("s", cts.Token));

        Assert.Equal(1, handler.Requests);
    }

    private static KeyVaultSecretProvider CreateProvider(FakeHandler handler)
    {
        var options = ResiliencePipelineProvider.WithoutSdkRetries(new SecretClientOptions
        {
            Transport = new HttpClientTransport(new HttpClient(handler))
        });
        var client = new SecretClient(new Uri("https://vault.vault.azure.net/"), new StubCredential(), options);
        return new KeyVaultSecretProvider(client, ResiliencePipelineProvider.GetKeyVaultPipeline(TimeSpan.FromMilliseconds(1)));
    }

    private sealed class FakeHandler(Func<int, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            var response = respond(Requests);
            response.Content = new StringContent("{}");
            return Task.FromResult(response);
        }
    }

    private sealed class StubCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => new("token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => new(GetToken(requestContext, cancellationToken));
    }
}
