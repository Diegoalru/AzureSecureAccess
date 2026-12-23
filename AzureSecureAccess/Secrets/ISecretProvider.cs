namespace AzureSecureAccess.Secrets;

/// <summary>
///     Abstraction for retrieving secrets from a vault (Read-only).
/// </summary>
/// <remarks>
///     The overloads that take a <see cref="CancellationToken" /> have a default implementation, so existing
///     implementations keep working. Override them to make the operation itself cancellable.
/// </remarks>
public interface ISecretReader
{
    Task<string> GetSecretValueAsync(string secretName);
    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion);

    Task<string> GetSecretValueAsync(string secretName, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled<string>(cancellationToken)
            : GetSecretValueAsync(secretName);

    Task<string> GetSecretVersionValueAsync(string secretName, string secretVersion, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled<string>(cancellationToken)
            : GetSecretVersionValueAsync(secretName, secretVersion);
}

/// <summary>
///     Abstraction for managing secrets in a vault (Read/Write/Delete).
/// </summary>
public interface ISecretManager : ISecretReader
{
    Task SetSecretValueAsync(string secretName, string secretValue);
    Task DeleteSecretAsync(string secretName);
    Task PurgeSecretAsync(string secretName);

    Task SetSecretValueAsync(string secretName, string secretValue, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled(cancellationToken)
            : SetSecretValueAsync(secretName, secretValue);

    Task DeleteSecretAsync(string secretName, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled(cancellationToken)
            : DeleteSecretAsync(secretName);

    Task PurgeSecretAsync(string secretName, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? Task.FromCanceled(cancellationToken)
            : PurgeSecretAsync(secretName);
}

internal static class SecretReaderExtensions
{
    // Without a real token, call the original member: test doubles written before the cancellable
    // overloads existed (e.g. Moq) only set that one up.
    internal static Task<string> ReadAsync(this ISecretReader reader, string name, string? version, CancellationToken cancellationToken)
        => (version, cancellationToken.CanBeCanceled) switch
        {
            (null, false) => reader.GetSecretValueAsync(name),
            (null, true) => reader.GetSecretValueAsync(name, cancellationToken),
            (_, false) => reader.GetSecretVersionValueAsync(name, version),
            (_, true) => reader.GetSecretVersionValueAsync(name, version, cancellationToken)
        };
}
