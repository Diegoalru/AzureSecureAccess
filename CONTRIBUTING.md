# Contributing

Questions, bugs and ideas are welcome in [Issues](https://github.com/Diegoalru/AzureSecureAccess/issues). For a change bigger than a fix, open an issue first, so
nobody works in vain. Report vulnerabilities [in private](https://github.com/Diegoalru/AzureSecureAccess/security/advisories/new).

## Working on the code

You need the .NET 10 and 11 SDKs, and Docker for the SQL Server tests.

```bash
dotnet test --filter-not-trait "Category=SqlServerIntegration"
dotnet test -f net10.0 --filter-trait "Category=SqlServerIntegration"
```

The second command skips the tests that need Azure. [How to run those](https://github.com/Diegoalru/AzureSecureAccess#integration-tests-key-vault--always-encrypted).

GitHub runs the same checks on every pull request. It also fails when:

- there is any compiler warning;
- a public member has no documentation;
- the public API of the last version changes in a way that breaks existing code;
- `CHANGELOG.md` has no section for the version in the project file.

## Style

- Code, messages and documentation are in English.
- A bug fix comes with a test that fails without it.
- Never write secret values to logs or exceptions.
