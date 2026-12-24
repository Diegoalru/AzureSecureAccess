using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Refuses master keys outside the trusted vaults. SQL Server says where the key is, and it may be compromised.
/// </summary>
/// <remarks>
///     The Key Vault provider has its own list, but it compares endings: trusting <c>data.vault.azure.net</c> there also
///     trusts <c>other-data.vault.azure.net</c>.
/// </remarks>
internal sealed partial class TrustedKeyStoreProvider : SqlColumnEncryptionKeyStoreProvider
{
    private readonly SqlColumnEncryptionKeyStoreProvider _inner;
    private readonly HashSet<string> _trusted;

    private TrustedKeyStoreProvider(SqlColumnEncryptionKeyStoreProvider inner, IEnumerable<string> vaults)
    {
        _inner = inner;
        _trusted = new HashSet<string>(vaults.Select(GetAuthority), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    ///     Without vaults, returns the provider as it is.
    /// </summary>
    internal static SqlColumnEncryptionKeyStoreProvider Wrap(SqlColumnEncryptionKeyStoreProvider inner, ICollection<string> vaults)
        => vaults.Count == 0 ? inner : new TrustedKeyStoreProvider(inner, vaults);

    internal static bool IsValidVault(string? vault) => FindAuthority(vault) is not null;

    public override TimeSpan? ColumnEncryptionKeyCacheTtl
    {
        get => _inner.ColumnEncryptionKeyCacheTtl;
        set => _inner.ColumnEncryptionKeyCacheTtl = value;
    }

    public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
        => For(masterKeyPath).DecryptColumnEncryptionKey(masterKeyPath, encryptionAlgorithm, encryptedColumnEncryptionKey);

    public override Task<byte[]> DecryptColumnEncryptionKeyAsync(string masterKeyPath, string encryptionAlgorithm,
        byte[] encryptedColumnEncryptionKey, CancellationToken cancellationToken)
        => For(masterKeyPath).DecryptColumnEncryptionKeyAsync(masterKeyPath, encryptionAlgorithm, encryptedColumnEncryptionKey, cancellationToken);

    public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
        => For(masterKeyPath).EncryptColumnEncryptionKey(masterKeyPath, encryptionAlgorithm, columnEncryptionKey);

    public override Task<byte[]> EncryptColumnEncryptionKeyAsync(string masterKeyPath, string encryptionAlgorithm,
        byte[] columnEncryptionKey, CancellationToken cancellationToken)
        => For(masterKeyPath).EncryptColumnEncryptionKeyAsync(masterKeyPath, encryptionAlgorithm, columnEncryptionKey, cancellationToken);

    public override byte[] SignColumnMasterKeyMetadata(string masterKeyPath, bool allowEnclaveComputations)
        => For(masterKeyPath).SignColumnMasterKeyMetadata(masterKeyPath, allowEnclaveComputations);

    public override Task<byte[]> SignColumnMasterKeyMetadataAsync(string masterKeyPath, bool allowEnclaveComputations,
        CancellationToken cancellationToken)
        => For(masterKeyPath).SignColumnMasterKeyMetadataAsync(masterKeyPath, allowEnclaveComputations, cancellationToken);

    public override bool VerifyColumnMasterKeyMetadata(string masterKeyPath, bool allowEnclaveComputations, byte[] signature)
        => For(masterKeyPath).VerifyColumnMasterKeyMetadata(masterKeyPath, allowEnclaveComputations, signature);

    public override Task<bool> VerifyColumnMasterKeyMetadataAsync(string masterKeyPath, bool allowEnclaveComputations,
        byte[] signature, CancellationToken cancellationToken)
        => For(masterKeyPath).VerifyColumnMasterKeyMetadataAsync(masterKeyPath, allowEnclaveComputations, signature, cancellationToken);

    private SqlColumnEncryptionKeyStoreProvider For(string masterKeyPath)
        => Uri.TryCreate(masterKeyPath, UriKind.Absolute, out var key) && key.Scheme == Uri.UriSchemeHttps && _trusted.Contains(key.Authority)
            ? _inner
            : throw new InvalidOperationException(
                $"SQL Server asked to use the master key '{masterKeyPath}', which is not in a trusted Key Vault. " +
                "If it is yours, add its vault to TrustedKeyVaults or WithTrustedKeyVaults(). Otherwise, the server may be compromised.");

    private static string GetAuthority(string vault) => FindAuthority(vault)
        ?? throw new ArgumentException($"'{vault}' is neither the name of a Key Vault nor its https address.", nameof(vault));

    private static string? FindAuthority(string? vault)
    {
        if (vault is null)
            return null;
        if (VaultName().IsMatch(vault))
            return $"{vault}.vault.azure.net";
        return Uri.TryCreate(vault, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? uri.Authority : null;
    }

    [GeneratedRegex(@"^[0-9A-Za-z-]+\z")]
    private static partial Regex VaultName();
}
