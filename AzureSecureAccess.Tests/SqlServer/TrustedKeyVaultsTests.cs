using Azure.Core;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;

namespace AzureSecureAccess.Tests.SqlServer;

public class TrustedKeyVaultsTests
{
    private static readonly byte[] Key = [1, 2, 3];

    [Theory]
    [InlineData("https://data.vault.azure.net/keys/k/1")]
    [InlineData("https://DATA.vault.azure.net:443/keys/k/1")]
    [InlineData("https://hsm.managedhsm.azure.net/keys/k/1")]
    public void KeysOfTrustedVaults_AreUsed(string path)
    {
        var store = Wrap(new LocalVault(path), "Data", "https://hsm.managedhsm.azure.net/");

        Assert.Equal(Key, store.DecryptColumnEncryptionKey(path, "RSA_OAEP", store.EncryptColumnEncryptionKey(path, "RSA_OAEP", Key)));
    }

    [Theory]
    [InlineData("https://other.vault.azure.net/keys/k/1")]
    // The list of the Key Vault provider would accept this one.
    [InlineData("https://other-data.vault.azure.net/keys/k/1")]
    [InlineData("https://data.vault.azure.net.example.com/keys/k/1")]
    [InlineData("https://data.vault.azure.net@example.com/keys/k/1")]
    [InlineData("https://data.vault.azure.net:8443/keys/k/1")]
    [InlineData("https://data.vault.azure.cn/keys/k/1")]
    [InlineData("http://data.vault.azure.net/keys/k/1")]
    [InlineData("data")]
    [InlineData("")]
    public async Task OtherKeys_NeverReachTheProvider(string path)
    {
        var inner = new Mock<SqlColumnEncryptionKeyStoreProvider>(MockBehavior.Strict);
        var store = Wrap(inner.Object, "data");
        var none = CancellationToken.None;

        Assert.Throws<InvalidOperationException>(() => store.DecryptColumnEncryptionKey(path, "RSA_OAEP", Key));
        Assert.Throws<InvalidOperationException>(() => store.EncryptColumnEncryptionKey(path, "RSA_OAEP", Key));
        Assert.Throws<InvalidOperationException>(() => store.SignColumnMasterKeyMetadata(path, false));
        Assert.Throws<InvalidOperationException>(() => store.VerifyColumnMasterKeyMetadata(path, false, Key));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.DecryptColumnEncryptionKeyAsync(path, "RSA_OAEP", Key, none));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.EncryptColumnEncryptionKeyAsync(path, "RSA_OAEP", Key, none));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.SignColumnMasterKeyMetadataAsync(path, false, none));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.VerifyColumnMasterKeyMetadataAsync(path, false, Key, none));
    }

    [Fact]
    public void WithoutVaults_TheProviderStaysAsItIs()
    {
        var inner = new LocalKeyStoreProvider();
        Assert.Same(inner, Wrap(inner));
    }

    [Theory]
    [InlineData]
    [InlineData("")]
    [InlineData("data", null)]
    [InlineData("data.vault.azure.net")]
    [InlineData("http://data.vault.azure.net")]
    public void InvalidVaults_AreRejected(params string?[] vaults)
        => Assert.Throws<ArgumentException>(() => new SecureConnectionBuilder().WithTrustedKeyVaults(vaults!));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Builder_AppliesTheListInAnyOrder(bool credentialFirst)
    {
        var credential = Mock.Of<ICredentialProvider>(c => c.GetCredential() == Mock.Of<TokenCredential>());
        var created = 0;
        var builder = new SecureConnectionBuilder { KeyStoreProviderFactory = _ => { created++; return new LocalKeyStoreProvider(); } };

        _ = credentialFirst
            ? builder.WithCredential(credential).WithTrustedKeyVaults("data")
            : builder.WithTrustedKeyVaults("data").WithCredential(credential);

        Assert.Equal(credentialFirst ? 2 : 1, created);
    }

    [Theory]
    [InlineData("data.vault.azure.net", "Patients.Diagnosis")]
    [InlineData("data", "Diagnosis")]
    [InlineData("data", "db.dbo.Patients.Diagnosis")]
    [InlineData("data", "Patients.")]
    [InlineData("data", "")]
    public async Task Options_AreValidated(string vault, string column)
    {
        await using var services = new ServiceCollection()
            .AddSecureSqlConnection(o =>
            {
                o.ConnectionString = "Server=x";
                o.TrustedKeyVaults.Add(vault);
                o.EncryptedColumns.Add(column);
            })
            .BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<ISecureSqlConnectionFactory>());
    }

    private static SqlColumnEncryptionKeyStoreProvider Wrap(SqlColumnEncryptionKeyStoreProvider inner, params string[] vaults)
        => TrustedKeyStoreProvider.Wrap(inner, vaults);
}
