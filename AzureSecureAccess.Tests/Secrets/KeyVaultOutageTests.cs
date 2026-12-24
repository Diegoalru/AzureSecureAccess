using Azure;
using Azure.Identity;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Secrets;
using AzureSecureAccess.SqlServer;
using AzureSecureAccess.Tests.Observability;
using Moq;

namespace AzureSecureAccess.Tests.Secrets;

public class KeyVaultOutageTests
{
    private static readonly TimeSpan Duration = TimeSpan.FromMinutes(45);
    private static readonly TimeSpan Outage = TimeSpan.FromHours(4);
    private static readonly Exception Down = new KeyVaultOperationException("down", new RequestFailedException(503, "down"));

    private readonly ManualClock _clock = new();
    private readonly Mock<ISecretReader> _vault = new();
    private int _calls;

    [Fact]
    public async Task DuringAnOutage_UsesTheExpiredValueAndTriesAgainEvery30Seconds()
    {
        using var cache = await CreateAsync(Outage);
        _clock.Advance(Duration);
        SetVault(Down);
        using var metrics = new MetricsRecorder();

        var values = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => cache.GetSecretValueAsync("s")));
        Assert.All(values, value => Assert.Equal("old", value));
        Assert.Equal(1, _calls);
        Assert.Equal(20, metrics.Entries.Count(e => e == "secret_cache.reads result=stale"));

        _clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal("old", await cache.GetSecretValueAsync("s"));
        Assert.Equal(2, _calls);

        SetVault("new");
        Assert.Equal("old", await cache.GetSecretValueAsync("s"));
        _clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal("new", await cache.GetSecretValueAsync("s"));
        Assert.Equal("new", await cache.GetSecretValueAsync("s"));
        Assert.Equal(3, _calls);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InAKnownOutage_OnlyOneCallerWaitsForTheNextTry(bool isStillAnOutage)
    {
        using var cache = await CreateAsync(Outage);
        _clock.Advance(Duration);
        SetVault(Down);
        await cache.GetSecretValueAsync("s");
        _clock.Advance(TimeSpan.FromSeconds(30));
        var answer = new TaskCompletionSource<string>();
        _vault.Setup(r => r.GetSecretValueAsync("s", It.IsAny<CancellationToken>())).Returns(answer.Task);

        var waiting = cache.GetSecretValueAsync("s");
        Assert.Equal("old", await cache.GetSecretValueAsync("s").WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.False(waiting.IsCompleted);

        var rejected = new KeyVaultAuthenticationException("no token", new AuthenticationFailedException("no token"));
        answer.SetException(isStillAnOutage ? Down : rejected);
        if (isStillAnOutage)
        {
            Assert.Equal("old", await waiting);
            return;
        }

        await Assert.ThrowsAsync<KeyVaultAuthenticationException>(() => waiting);
        await Assert.ThrowsAsync<KeyVaultAuthenticationException>(() => cache.GetSecretValueAsync("s"));
    }

    [Fact]
    public async Task TheExtraTime_HasAnEnd()
    {
        using var cache = await CreateAsync(Outage);
        SetVault(Down);

        _clock.Advance(Duration + Outage - TimeSpan.FromSeconds(10));
        Assert.Equal("old", await cache.GetSecretValueAsync("s"));
        _clock.Advance(TimeSpan.FromSeconds(10));

        await Assert.ThrowsAsync<KeyVaultOperationException>(() => cache.GetSecretValueAsync("s"));
    }

    [Fact]
    public async Task ByDefault_AnExpiredValueIsNeverUsed()
    {
        using var cache = await CreateAsync(TimeSpan.Zero);
        _clock.Advance(Duration);
        SetVault(Down);

        await Assert.ThrowsAsync<KeyVaultOperationException>(() => cache.GetSecretValueAsync("s"));
    }

    public static TheoryData<Exception, bool> Answers => new()
    {
        { new KeyVaultAccessDeniedException("denied", new RequestFailedException(403, "denied")), true },
        { new KeyVaultSecretNotFoundException("s", new RequestFailedException(404, "missing")), true },
        { new KeyVaultAuthenticationException("no token", new AuthenticationFailedException("no token")), false },
        { new KeyVaultOperationException("other", new RequestFailedException(400, "other")), false },
        { new InvalidOperationException("bug"), false }
    };

    [Theory]
    [MemberData(nameof(Answers), DisableDiscoveryEnumeration = true)]
    public async Task WhenItIsNotAnOutage_Fails(Exception answer, bool forgets)
    {
        using var cache = await CreateAsync(Outage);
        _clock.Advance(Duration);
        SetVault(answer);

        Assert.Same(answer, await Assert.ThrowsAnyAsync<Exception>(() => cache.GetSecretValueAsync("s")));

        SetVault(Down);
        if (forgets)
            await Assert.ThrowsAsync<KeyVaultOperationException>(() => cache.GetSecretValueAsync("s"));
        else
            Assert.Equal("old", await cache.GetSecretValueAsync("s"));
    }

    [Fact]
    public async Task ARejectedValue_IsNotUsedAgain()
    {
        using var cache = await CreateAsync(Outage);
        _clock.Advance(Duration);
        SetVault(Down);

        await Assert.ThrowsAsync<KeyVaultOperationException>(() => cache.RefreshAsync("s", "old", CancellationToken.None));
    }

    [Fact]
    public async Task AVaultThatNeverAnswers_IsNotWaitedForLong()
    {
        using var cache = await CreateAsync(Outage);
        _clock.Advance(Duration);
        _vault.Setup(r => r.GetSecretValueAsync("s", It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken token) =>
            {
                await Task.Delay(Timeout.Infinite, token);
                return "";
            });

        Assert.Equal("old", await cache.GetSecretValueAsync("s").WaitAsync(TimeSpan.FromSeconds(30)));

        // But whoever asks can still give up.
        _clock.Advance(TimeSpan.FromMinutes(1));
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.GetSecretValueAsync("s", cancellation.Token));
    }

    [Fact]
    public async Task HugeDurations_DoNotOverflow()
    {
        SetVault("old");
        using var cache = new CachedSecretProvider(_vault.Object, TimeSpan.FromDays(100_000)) { OutageDuration = TimeSpan.MaxValue, Clock = _clock };

        Assert.Equal("old", await cache.GetSecretValueAsync("s"));
        Assert.Equal("old", await cache.GetSecretValueAsync("s"));
    }

    [Fact]
    public void NegativeDurations_AreRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new CachedSecretProvider(_vault.Object) { OutageDuration = TimeSpan.FromTicks(-1) });
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecureConnectionBuilder().WithCaching(null, TimeSpan.FromTicks(-1)));
    }

    private async Task<CachedSecretProvider> CreateAsync(TimeSpan outage)
    {
        SetVault("old");
        var cache = new CachedSecretProvider(_vault.Object, Duration) { OutageDuration = outage, Clock = _clock };
        await cache.GetSecretValueAsync("s");
        _calls = 0;
        return cache;
    }

    private void SetVault(object answer) => _vault
        .Setup(r => r.GetSecretValueAsync("s", It.IsAny<CancellationToken>()))
        .Returns(async () =>
        {
            Interlocked.Increment(ref _calls);
            await Task.Yield();
            return answer as string ?? throw (Exception)answer;
        });
}
