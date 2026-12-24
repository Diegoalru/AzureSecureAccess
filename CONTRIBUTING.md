# Contributing

Questions, bugs and ideas are welcome in [Issues](https://github.com/Diegoalru/AzureSecureAccess/issues). For a change bigger than a fix, open an issue first, so
nobody works in vain. Report vulnerabilities [in private](https://github.com/Diegoalru/AzureSecureAccess/security/advisories/new).

## Working on the code

You need the .NET 10 and 11 SDKs, and Docker for the SQL Server tests.

```bash
dotnet test --filter-not-trait "Category=SqlServerIntegration"
dotnet test -f net10.0 --filter-trait "Category=SqlServerIntegration"
```

The second command skips the tests that need Azure. [How to run those](#tests-that-need-azure).

GitHub runs the same checks on every pull request. It also fails when:

- there is any compiler warning;
- a public member has no documentation;
- the public API of the last version changes in a way that breaks existing code;
- `CHANGELOG.md` has no section for the version in `Package.props`.

## Tests that need Azure

They are skipped unless `RUN_INTEGRATION_TESTS=true` is set.

Required environment variables:

- `RUN_INTEGRATION_TESTS=true`
- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_KEYVAULT_KEY_ID`
- `AZURE_KEYVAULT_NAME`
- `AZURE_SQL_SERVER` and `AZURE_SQL_DATABASE` (optional, for the Azure SQL test; the app registration must be the server's Microsoft Entra administrator)

Instead of `AZURE_KEYVAULT_KEY_ID` you can set:

- `AZURE_KEY_NAME`
- `AZURE_KEY_VERSION`

Provision a Key Vault + RSA key + app registration:

- Bash: `./scripts/provision-keyvault.sh <resource-group> <location> <keyvault-name> <app-name>`
- PowerShell: `./scripts/provision-keyvault.ps1 -ResourceGroup <rg> -Location <loc> -KeyVaultName <kv> -AppName <app>`

Run integration tests:

```bash
RUN_INTEGRATION_TESTS=true dotnet test -f net10.0 --filter-trait "Category=SqlServerIntegration"
```

`./run-tests.sh` loads these variables from a `.env` file (see `.env.example`).

## Style

- Code, messages and documentation are in English.
- A bug fix comes with a test that fails without it.
- Never write secret values to logs or exceptions.

## How the code is organized

The library is organized by **domain**, not technical layers:

```
AzureSecureAccess
├── Authentication/       ← How to authenticate with Azure
├── Secrets/             ← How to manage secrets
├── Certificates/        ← How to retrieve certificates
├── DependencyInjection/ ← How to register everything in a host
├── HealthChecks/        ← How to know that everything works
└── SqlServer/           ← How to connect to SQL Server with encryption
```

Each namespace answers a specific question:

- **`Authentication`**: *How do I prove I'm authorized?*
- **`Secrets`**: *Where are my configuration secrets?*
- **`Certificates`**: *Where are my X509 certificates?*
- **`SqlServer`**: *How do I connect securely to SQL Server?*

## Releasing

1. Set `Version` in `Package.props` and describe the changes in `CHANGELOG.md`, under a heading with that number.
2. In the same file, set `PackageValidationBaselineVersion` to the last published version. GitHub warns when it is behind.
3. To see the packages before, run `./scripts/pack.sh`: it leaves them in `artifacts`.
4. Merge to `master`, wait for the checks, and push a tag with the same number:

```bash
git tag 2.2.0
git push origin 2.2.0
```

GitHub Actions publishes both packages to NuGet.org and creates the release with those notes.
