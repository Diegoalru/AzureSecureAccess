using System.Security.Cryptography;
using Microsoft.Data.SqlClient;

/// <summary>
///     Stands in for Azure Key Vault, so the demo runs without an Azure account. For demos only: the key lives in memory
///     and is lost when the program ends.
/// </summary>
internal sealed class DemoKeyStore : SqlColumnEncryptionKeyStoreProvider
{
    private readonly RSA _masterKey = RSA.Create(2048);

    public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
        => _masterKey.Encrypt(columnEncryptionKey, RSAEncryptionPadding.OaepSHA256);

    public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
        => _masterKey.Decrypt(encryptedColumnEncryptionKey, RSAEncryptionPadding.OaepSHA256);
}
