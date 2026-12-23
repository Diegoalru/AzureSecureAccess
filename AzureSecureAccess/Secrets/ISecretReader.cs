namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for retrieving secrets from a vault (Read-only).
/// </summary>
public interface ISecretReader
{
    /// <summary>
    ///     Gets the latest version of a secret.
    /// </summary>
    Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken = default);
    /// <summary>
    ///     Gets one specific version of a secret.
    /// </summary>
    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken = default);
}
