# Errors, health checks, metrics and logs

## Retries and exceptions

The library includes built-in resilience using **Polly** to handle transient errors (network issues, throttling) and provides domain-specific exceptions for fatal errors.

- **Automatic Retries**: Operations are retried up to 3 times on network failures, 408 (Timeout), 429 (Too Many Requests), and 5xx (Server Errors), honoring `Retry-After`.
- **Your own `SecretClient`**: `new KeyVaultSecretProvider(client)` relies on the client's `Retry` options. If you also pass a Polly pipeline, set `Retry.MaxRetries = 0` on the client; otherwise both layers multiply.
- **Cancellation**: Async operations accept a `CancellationToken`. Cancelling throws `OperationCanceledException`, never a wrapped exception.
- **Specific Exceptions**:
    - `KeyVaultSecretNotFoundException`: When a secret does not exist (404).
    - `KeyVaultCertificateNotFoundException`: When a certificate does not exist (404).
    - `KeyVaultAccessDeniedException`: When permissions are missing (403).
    - `KeyVaultAuthenticationException`: When no Azure token can be obtained (expired secret, no credential available).
    - `KeyVaultOperationException`: For other Azure-related failures.
- **`IsFatal`**: Every exception above has it. It is `false` when the failure is transient and trying again later may work.

## Health checks

```csharp
builder.Services.AddHealthChecks()
    .AddSecureSqlConnectionCheck()         // Or ("people") for a named connection
    .AddKeyVaultExpirationCheck(options => // Warns 30 days before, or options.WarningPeriod
    {
        options.SecretNames.Add("SqlConnectionString");
        options.CertificateNames.Add("MyCertificate");
    });

app.MapHealthChecks("/health"); // ASP.NET Core
```

| Method                        | Purpose                                                      |
|-------------------------------|--------------------------------------------------------------|
| `AddSecureSqlConnectionCheck` | Checks that a connection opens and answers a query           |
| `AddKeyVaultExpirationCheck`  | Warns before a secret or certificate of a vault expires      |

- `AddSecureSqlConnectionCheck` opens the connection and runs a query. When it fails, the health report does not say why, because it may be public: the exception goes to the log. For Entity Framework Core, use `AddSecureDbContextCheck<AppDbContext>()`.
- With the server down, SqlClient keeps trying for `Connect Timeout`, 15 seconds by default. If whoever asks waits less, e.g. a load balancer, set `timeout: TimeSpan.FromSeconds(5)`.
- `AddKeyVaultExpirationCheck` answers `Degraded` when something expires soon, already expired or cannot be read, so a date alone does not take your application down. Change it for the last two with `failureStatus`. It reads each date once an hour at most, and needs the same permission as reading the secret or certificate.
- It only sees dates set in Key Vault. A secret has none unless you give it one.
- Its description names the secrets. ASP.NET Core does not return it by default; keep that in mind if you write your own response.

## Metrics

They cover what SqlClient and the Azure SDK do not measure. With OpenTelemetry, call `metrics.AddMeter("AzureSecureAccess")`:

| Metric | Type | Tags |
|--------|------|------|
| `azure_secure_access.secret_cache.reads` | Counter | `result`: `hit`, `miss`, or `stale` when Key Vault did not answer |
| `azure_secure_access.key_vault.duration` | Histogram, seconds | `kind`: `secret` or `certificate`; `operation`; `error.type` if it failed |
| `azure_secure_access.sql.login_retries` | Counter | `result`: `success` or `failure` |

`key_vault.duration` includes retries and, the first time, signing in to Azure. `login_retries` counts the logins tried again because the password was rotated. No metric holds names of secrets, servers or users. The calls that unwrap the encryption keys are made by SqlClient and are not included.

## Logging

All providers in the library support `ILogger<T>` for structured logging. You can pass your own logger or a `ILoggerFactory` to the fluent builders.

- **Traceability**: Logs include Azure resource names (Key Vault URI, certificate names) but **never** the actual values of secrets or certificates.
- **Cache Insights**: `CachedSecretProvider` logs HIT/MISS events to help optimize cache durations.
- **Authentication Visibility**: Providers log which authentication method is being used (including Client ID and Tenant ID where applicable).

With the builder:

```csharp
var connection = await new SecureConnectionBuilder()
    .WithCredential(credential)
    .WithConnectionStringFromKeyVault("my-vault", "MySecret")
    .WithLoggerFactory(myLoggerFactory) // All internal operations will be logged
    .BuildAsync();
```
