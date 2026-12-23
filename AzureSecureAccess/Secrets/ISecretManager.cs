namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for managing secrets in a vault (Read/Write/Delete).
/// </summary>
public interface ISecretManager : ISecretReader
{
    Task SetSecretValueAsync(string secretName, string secretValue, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Starts deleting a secret. It does not wait for the vault to finish the operation.
    /// </summary>
    Task DeleteSecretAsync(string secretName, CancellationToken cancellationToken = default);

    Task PurgeSecretAsync(string secretName, CancellationToken cancellationToken = default);
}
