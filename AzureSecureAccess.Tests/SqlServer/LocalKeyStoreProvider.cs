using System.Security.Cryptography;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.Tests.SqlServer;

/// <summary>
///     Stands in for Key Vault: wraps column encryption keys with an in-memory RSA key.
/// </summary>
internal sealed class LocalKeyStoreProvider : SqlColumnEncryptionKeyStoreProvider
{
    private readonly RSA _key = RSA.Create(2048);

    public int Decryptions { get; private set; }

    public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
    {
        Decryptions++;
        return _key.Decrypt(encryptedColumnEncryptionKey, RSAEncryptionPadding.OaepSHA1);
    }

    public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
        => _key.Encrypt(columnEncryptionKey, RSAEncryptionPadding.OaepSHA1);
}
