namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for retrieving secrets from a vault.
/// </summary>
public interface ISecretProvider
{
    Task<string> GetSecretValueAsync(string secretName);
    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion);
}