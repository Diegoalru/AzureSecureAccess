using System.Runtime.CompilerServices;

namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Skips the test unless the Azure settings are present.
/// </summary>
public sealed class AzureFactAttribute : FactAttribute
{
    public AzureFactAttribute([CallerFilePath] string? sourceFilePath = null, [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
        => Skip = IntegrationTestSettings.GetSkipReason();
}

/// <inheritdoc cref="AzureFactAttribute" />
public sealed class AzureTheoryAttribute : TheoryAttribute
{
    public AzureTheoryAttribute([CallerFilePath] string? sourceFilePath = null, [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
        => Skip = IntegrationTestSettings.GetSkipReason();
}
