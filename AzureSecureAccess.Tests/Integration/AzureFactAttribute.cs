namespace AzureSecureAccess.Tests.Integration;

/// <summary>
///     Skips the test unless the Azure settings are present. xunit 2 can only skip before the test starts.
/// </summary>
public sealed class AzureFactAttribute : FactAttribute
{
    public AzureFactAttribute() => Skip = IntegrationTestSettings.GetSkipReason();
}

/// <inheritdoc cref="AzureFactAttribute" />
public sealed class AzureTheoryAttribute : TheoryAttribute
{
    public AzureTheoryAttribute() => Skip = IntegrationTestSettings.GetSkipReason();
}
