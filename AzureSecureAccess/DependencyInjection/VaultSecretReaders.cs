using System.Collections.Concurrent;
using AzureSecureAccess.Secrets;

namespace AzureSecureAccess.DependencyInjection;

/// <summary>
///     One reader, and therefore one cache, for each vault that connections name on their own.
/// </summary>
internal sealed class VaultSecretReaders(Func<Uri, ISecretReader> create) : IDisposable
{
    private readonly ConcurrentDictionary<Uri, Lazy<ISecretReader>> _readers = new();

    public ISecretReader Get(Uri vaultUri)
        => _readers.GetOrAdd(vaultUri, uri => new Lazy<ISecretReader>(() => create(uri))).Value;

    public void Dispose()
    {
        foreach (var reader in _readers.Values)
            if (reader.IsValueCreated)
                (reader.Value as IDisposable)?.Dispose();
    }
}
