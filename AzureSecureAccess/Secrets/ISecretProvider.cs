namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for retrieving secrets from a vault (Read-only).
/// </summary>
public interface ISecretReader
{
    Task<string> GetSecretValueAsync(string secretName);
    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion);
}

/// <summary>
///     Abstraction for managing secrets in a vault (Read/Write/Delete).
/// </summary>
public interface ISecretManager : ISecretReader
{
    Task SetSecretValueAsync(string secretName, string secretValue);
    Task DeleteSecretAsync(string secretName);
    Task PurgeSecretAsync(string secretName);
}