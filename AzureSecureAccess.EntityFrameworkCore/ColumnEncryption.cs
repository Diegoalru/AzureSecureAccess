namespace Microsoft.EntityFrameworkCore;

/// <summary>
///     How Always Encrypted protects a column.
/// </summary>
public enum ColumnEncryption
{
    /// <summary>
    ///     Equal values look different. The safest, but the column cannot be used in filters, joins or indexes.
    /// </summary>
    Randomized,

    /// <summary>
    ///     Equal values look the same, so the column can be compared for equality and indexed. It shows which rows hold the
    ///     same value: avoid it when there are few possible ones.
    /// </summary>
    Deterministic
}
