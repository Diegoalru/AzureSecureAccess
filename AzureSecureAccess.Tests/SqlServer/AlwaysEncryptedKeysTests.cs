using Azure.Core;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Moq;

namespace AzureSecureAccess.Tests.SqlServer;

public class AlwaysEncryptedKeysTests
{
    private static readonly Uri KeyId = new("https://vault.vault.azure.net/keys/key/1");

    [Fact]
    public void CreateScript_WrapsANewKeyEachTime_WithoutRevealingIt()
    {
        var received = new List<byte[]>();
        var plain = new List<string>();
        var keyStore = new Mock<SqlColumnEncryptionKeyStoreProvider>();
        keyStore.Setup(k => k.EncryptColumnEncryptionKey(KeyId.AbsoluteUri, "RSA_OAEP", It.IsAny<byte[]>()))
            .Callback((string _, string _, byte[] key) =>
            {
                received.Add(key);
                plain.Add(Convert.ToHexString(key));
            })
            .Returns([0xAB, 0xCD]);

        var script = AlwaysEncryptedKeys.CreateScript(keyStore.Object, KeyId, "CMK", "CEK");
        AlwaysEncryptedKeys.CreateScript(keyStore.Object, KeyId, "CMK", "CEK");

        Assert.Contains("ENCRYPTED_VALUE = 0xABCD", script);
        Assert.Contains($"KEY_PATH = '{KeyId}'", script);
        Assert.DoesNotContain(plain[0], script);
        Assert.Equal(64, plain[0].Length);
        Assert.NotEqual(plain[0], plain[1]);
        Assert.All(received, key => Assert.All(key, b => Assert.Equal(0, b)));
    }

    [Fact]
    public void CreateScript_EscapesNames()
    {
        var script = AlwaysEncryptedKeys.CreateScript(
            new LocalKeyStoreProvider(), new Uri("https://vault.vault.azure.net/keys/it's/1"), "a]b", "c]; DROP TABLE x;--");

        Assert.Contains("CREATE COLUMN MASTER KEY [a]]b]", script);
        Assert.Contains("CREATE COLUMN ENCRYPTION KEY [c]]; DROP TABLE x;--]", script);
        Assert.Contains("keys/it''s/1'", script);
    }

    [Theory]
    [InlineData("https://vault.vault.azure.net/keys/key")]
    [InlineData("https://vault.vault.azure.net/keys/key/")]
    [InlineData("https://vault.vault.azure.net/secrets/key/1")]
    [InlineData("http://vault.vault.azure.net/keys/key/1")]
    [InlineData("keys/key/1")]
    public void CreateScript_WithoutAFullKeyAddress_Throws(string keyId)
        => Assert.Throws<ArgumentException>("keyId", () => AlwaysEncryptedKeys.CreateScript(
            Mock.Of<TokenCredential>(), new Uri(keyId, UriKind.RelativeOrAbsolute)));
}
