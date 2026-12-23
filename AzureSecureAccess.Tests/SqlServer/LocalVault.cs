using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.Tests.SqlServer;

/// <summary>
///     Stands in for a Key Vault with several keys, each with its own address.
/// </summary>
internal sealed class LocalVault : SqlColumnEncryptionKeyStoreProvider
{
    private readonly Dictionary<string, LocalKeyStoreProvider> _keys;

    public LocalVault(params string[] paths) => _keys = paths.ToDictionary(path => path, _ => new LocalKeyStoreProvider());

    private LocalVault(Dictionary<string, LocalKeyStoreProvider> keys) => _keys = keys;

    /// <summary>
    ///     The same vault, for an identity that can only use one of the keys.
    /// </summary>
    public LocalVault With(string path) => new(new Dictionary<string, LocalKeyStoreProvider> { [path] = _keys[path] });

    public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
        => Find(masterKeyPath).DecryptColumnEncryptionKey(masterKeyPath, encryptionAlgorithm, encryptedColumnEncryptionKey);

    public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
        => Find(masterKeyPath).EncryptColumnEncryptionKey(masterKeyPath, encryptionAlgorithm, columnEncryptionKey);

    private LocalKeyStoreProvider Find(string path)
        => _keys.TryGetValue(path, out var key) ? key : throw new UnauthorizedAccessException($"No access to {path}.");
}
