using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace AzureSecureAccess.SqlServer;

/// <summary>
///     Result of <c>DiagnoseAsync</c>. Print it to see the whole report.
/// </summary>
public sealed class SqlConnectionDiagnosis
{
    private SqlConnectionDiagnosis(IReadOnlyList<SqlConnectionCheck> checks) => Checks = checks;

    /// <summary>
    ///     Checks made, in order. When one makes the next ones impossible, they are left out.
    /// </summary>
    public IReadOnlyList<SqlConnectionCheck> Checks { get; }

    /// <summary>
    ///     Whether no problem was found. Warnings do not count.
    /// </summary>
    public bool Succeeded => Checks.All(check => check.Succeeded);

    /// <summary>
    ///     One line per check. It holds no secret, but it names servers, users and keys.
    /// </summary>
    public override string ToString() => string.Join(Environment.NewLine, Checks);

    internal static async Task<SqlConnectionDiagnosis> RunAsync(Func<CancellationToken, Task<SqlConnection>> open,
        Func<SqlColumnEncryptionKeyStoreProvider> createKeyStore, IEnumerable<string> encryptedColumns, CancellationToken cancellationToken)
    {
        var checks = new List<SqlConnectionCheck>();
        try
        {
            await RunAsync(checks, open, createKeyStore, encryptedColumns, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            checks.Add(new SqlConnectionCheck(checks.Count == 0 ? "Open the connection" : "Read the database", ex.Message));
        }

        return new SqlConnectionDiagnosis(checks);
    }

    private static async Task RunAsync(List<SqlConnectionCheck> checks, Func<CancellationToken, Task<SqlConnection>> open,
        Func<SqlColumnEncryptionKeyStoreProvider> createKeyStore, IEnumerable<string> encryptedColumns, CancellationToken cancellationToken)
    {
        var connection = await open(cancellationToken).ConfigureAwait(false);
        await using var _ = connection.ConfigureAwait(false);
        checks.Add(new SqlConnectionCheck("Open the connection"));

        var settings = new SqlConnectionStringBuilder(connection.ConnectionString);
        checks.Add(new SqlConnectionCheck("The connection settings are safe", warning: FindUnsafeSettings(settings)));

        var isEnabled = settings.ColumnEncryptionSetting == SqlConnectionColumnEncryptionSetting.Enabled;
        checks.Add(new SqlConnectionCheck("Always Encrypted is on", isEnabled
            ? null
            : "It is off, so encrypted columns are returned as bytes. Use EnableAlwaysEncrypted or WithAlwaysEncrypted()."));

        foreach (var column in encryptedColumns)
            checks.Add(new SqlConnectionCheck($"Column '{column}' is encrypted",
                await ColumnKeys.FindProblemAsync(connection, column, cancellationToken).ConfigureAwait(false)));

        var missing = await ColumnKeys.FindMissingPermissionsAsync(connection, cancellationToken).ConfigureAwait(false);
        checks.Add(new SqlConnectionCheck("See the definitions of the encryption keys", missing));
        // Without them, the keys do not show up in the next query.
        if (missing is not null)
            return;

        var keys = await ColumnKeys.ReadAsync(connection, cancellationToken).ConfigureAwait(false);
        // A new instance: the one in use would answer from its cache.
        var keyStore = createKeyStore();
        foreach (var key in keys.GroupBy(value => value.Name))
            checks.Add(new SqlConnectionCheck($"Use the encryption key '{key.Key}'",
                await FindProblemAsync(keyStore, [.. key], cancellationToken).ConfigureAwait(false)));
    }

    private static string? FindUnsafeSettings(SqlConnectionStringBuilder settings)
    {
        var warnings = new List<string>();
        if (settings.Encrypt == SqlConnectionEncryptOption.Optional)
            warnings.Add("With 'Encrypt=False', whatever is not in an encrypted column can be read on the network.");
        // 'Encrypt=Strict' always validates the certificate.
        if (settings.TrustServerCertificate && settings.Encrypt != SqlConnectionEncryptOption.Strict)
            warnings.Add("With 'TrustServerCertificate=True', the application cannot tell if another server took the place of yours.");
        if (settings.PersistSecurityInfo)
            warnings.Add("With 'Persist Security Info=True', any code that gets the connection can read its password.");
        return warnings.Count == 0 ? null : string.Join(" ", warnings);
    }

    /// <summary>
    ///     While its master key is being rotated, a column key has two values and one is enough.
    /// </summary>
    private static async Task<string?> FindProblemAsync(SqlColumnEncryptionKeyStoreProvider keyStore,
        IReadOnlyList<ColumnKeyValue> values, CancellationToken cancellationToken)
    {
        var problems = new List<string>();
        foreach (var value in values)
        {
            if (!value.IsInKeyVault)
            {
                problems.Add($"Its master key is in '{value.KeyStoreName}', not in Key Vault.");
                continue;
            }

            try
            {
                CryptographicOperations.ZeroMemory(await value.UnwrapAsync(keyStore, cancellationToken).ConfigureAwait(false));
                return null;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                problems.Add($"Could not unwrap it with '{value.MasterKeyPath}': {ex.GetBaseException().Message} If it is a " +
                             "permission, the identity needs get, unwrapKey and verify on that key, or the 'Key Vault Crypto User' role.");
            }
        }

        return string.Join(" ", problems);
    }
}

/// <summary>
///     One of the checks of <see cref="SqlConnectionDiagnosis" />.
/// </summary>
public sealed class SqlConnectionCheck
{
    internal SqlConnectionCheck(string name, string? problem = null, string? warning = null)
    {
        Name = name;
        Problem = problem;
        Warning = warning;
    }

    /// <summary>
    ///     What was checked.
    /// </summary>
    public string Name { get; }

    /// <summary>
    ///     What is wrong and how to fix it. Null when the check passed.
    /// </summary>
    public string? Problem { get; }

    /// <summary>
    ///     Something that works but is not safe, e.g. outside your own computer. Null when there is nothing to say.
    /// </summary>
    public string? Warning { get; }

    /// <summary>
    ///     Whether the check passed.
    /// </summary>
    public bool Succeeded => Problem is null;

    /// <inheritdoc />
    public override string ToString() => this switch
    {
        { Succeeded: false } => $"FAILED  {Name}: {Problem}",
        { Warning: not null } => $"WARNING {Name}: {Warning}",
        _ => $"OK      {Name}"
    };
}
