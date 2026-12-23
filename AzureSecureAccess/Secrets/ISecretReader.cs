namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for retrieving secrets from a vault (Read-only).
/// </summary>
public interface ISecretReader
{
    Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default);
    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default);
}
