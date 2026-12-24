# Upgrading from 1.x

- **.NET 10 or later is required**, because SqlClient 8 requires it. Stay on 1.4.0 for .NET 8 or 9.
- **SqlClient goes from 6 to 8.** Among [its changes](https://github.com/dotnet/SqlClient/blob/main/release-notes/8.0/8.0.0.md), waiting for a pooled connection now counts toward `Connect Timeout`, and `MultiSubnetFailover` is on by default.
- **`SecureConnectionBuilder` no longer registers a credential for the whole process.** If other code relied on that, call `AlwaysEncryptedProvider.RegisterKeyVaultProvider`.
- **Column encryption providers your application registers globally are not used by connections from this library**, except the ones built into SqlClient.
- **Async methods have a single overload with an optional `CancellationToken`.** Calls compile unchanged. Your own `ISecretReader`, `ISecretManager` or `ICertificateProvider`, and mocks of them, need the new parameter.
- **`ResiliencePipelineProvider` is now internal**, and the logger of every provider is optional. `KeyVaultCertificateProvider` accepts a custom pipeline only together with your own clients.
- **Exception and log messages are in English.** Check any alert or test that looks for the Spanish text.
