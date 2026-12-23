namespace AzureSecureAccess.Tests.Integration;

public sealed class IntegrationTestSettings
{
    public string? TenantId { get; private set; }
    public string? ClientId { get; private set; }
    public string? ClientSecret { get; private set; }
    public string? KeyVaultName { get; private set; }
    public string? KeyId { get; private set; }
    public bool KeepDatabase { get; private set; }
    public string SkipReason { get; private set; } = string.Empty;

    public bool ShouldRun { get; private set; }

    /// <summary>
    ///     Returns null when the tests can run.
    /// </summary>
    public static string? GetSkipReason()
    {
        var settings = LoadFromEnvironment();
        return settings.ShouldRun ? null : settings.SkipReason;
    }

    public static IntegrationTestSettings LoadFromEnvironment()
    {
        var settings = new IntegrationTestSettings
        {
            TenantId = Environment.GetEnvironmentVariable("AZURE_TENANT_ID"),
            ClientId = Environment.GetEnvironmentVariable("AZURE_CLIENT_ID"),
            ClientSecret = Environment.GetEnvironmentVariable("AZURE_CLIENT_SECRET"),
            KeyVaultName = Environment.GetEnvironmentVariable("AZURE_KEYVAULT_NAME"),
            KeyId = Environment.GetEnvironmentVariable("AZURE_KEYVAULT_KEY_ID")
        };

        var keepDb = Environment.GetEnvironmentVariable("AZURE_TESTS_KEEP_DB");
        settings.KeepDatabase = string.Equals(keepDb, "true", StringComparison.OrdinalIgnoreCase);

        var runIntegration = Environment.GetEnvironmentVariable("RUN_INTEGRATION_TESTS");
        if (!string.Equals(runIntegration, "true", StringComparison.OrdinalIgnoreCase))
        {
            settings.SkipReason = "Integration tests are disabled. Set RUN_INTEGRATION_TESTS=true to enable.";
            settings.ShouldRun = false;
            return settings;
        }

        if (string.IsNullOrWhiteSpace(settings.KeyId))
        {
            var keyName = Environment.GetEnvironmentVariable("AZURE_KEY_NAME");
            var keyVersion = Environment.GetEnvironmentVariable("AZURE_KEY_VERSION");

            if (!string.IsNullOrWhiteSpace(settings.KeyVaultName) &&
                !string.IsNullOrWhiteSpace(keyName) &&
                !string.IsNullOrWhiteSpace(keyVersion))
                settings.KeyId =
                    $"https://{settings.KeyVaultName}.vault.azure.net/keys/{keyName}/{keyVersion}";
        }

        if (string.IsNullOrWhiteSpace(settings.TenantId) ||
            string.IsNullOrWhiteSpace(settings.ClientId) ||
            string.IsNullOrWhiteSpace(settings.ClientSecret) ||
            string.IsNullOrWhiteSpace(settings.KeyId) ||
            string.IsNullOrWhiteSpace(settings.KeyVaultName))
        {
            settings.SkipReason =
                "Integration test skipped. Set RUN_INTEGRATION_TESTS=true and provide " +
                "AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_KEYVAULT_NAME and AZURE_KEYVAULT_KEY_ID " +
                "(or AZURE_KEY_NAME + AZURE_KEY_VERSION).";
            settings.ShouldRun = false;
            return settings;
        }

        settings.ShouldRun = true;
        return settings;
    }
}
