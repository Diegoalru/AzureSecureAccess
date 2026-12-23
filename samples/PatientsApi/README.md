# Sample API: patients with encrypted data

An ASP.NET Core API that stores patients with Entity Framework Core. The national id and the diagnosis are encrypted
before they leave the application, so SQL Server and its administrators never see them.

| Request                 | What it shows                                                   |
|-------------------------|-----------------------------------------------------------------|
| `POST /patients`        | Writing encrypted columns, and a unique constraint on one       |
| `GET /patients/{id}`    | Reading them decrypted                                          |
| `POST /patients/search` | Searching by an encrypted column, without the value in the URL  |
| `GET /health`           | Whether the database can be used, without saying why not        |

> The sample has no sign-in: anyone who reaches it can read the data. Add
> [authentication](https://learn.microsoft.com/aspnet/core/security/authentication/) before storing real data.

## Run it on your computer

With Docker and the .NET 10 SDK, and no Azure account. From this folder:

```bash
docker compose -f ../AlwaysEncryptedDemo/compose.yaml up --wait
dotnet run
```

In another terminal, `./check.sh http://localhost:5080` tries every request. To see what SQL Server stores:

```bash
docker compose -f ../AlwaysEncryptedDemo/compose.yaml exec sql /opt/mssql-tools18/bin/sqlcmd \
  -C -S localhost -U sa -P 'Demo_password!1' -d PatientsApi -W -Q "SELECT Name, NationalId, Diagnosis FROM Patients"
```

Every start creates the database again. To finish: `docker compose -f ../AlwaysEncryptedDemo/compose.yaml down`.

## Use your own database

1. Follow [the guide](../../docs/always-encrypted-setup.md) up to step 3, including the permissions of the application,
   and create the table with [schema.sql](schema.sql).
2. Set where the database is, e.g. with environment variables. With a passwordless connection there is no secret at all:

   ```bash
   Database__ConnectionString="Server=my-server.database.windows.net;Database=my-db;Authentication=Active Directory Managed Identity"
   ```

   If the connection string has a password, keep it in Key Vault:

   ```bash
   Database__KeyVaultName="my-keyvault"
   Database__ConnectionStringSecretName="SqlConnectionString"
   ```

Outside development, the API uses the managed identity of the Azure service that hosts it. In development it uses your
own, from `az login`; there, write `Active Directory Default` in the connection string.

If the database is not ready, the log says at startup what is missing, e.g. a permission.

Tried on Azure App Service (Linux, free plan) with a system-assigned identity and Azure SQL, in both ways.
`./check.sh https://my-app.azurewebsites.net` checks yours. While it is a sample, allow only your own address in the
access restrictions of the web app.

## Files

- [Program.cs](Program.cs): configuration and requests.
- [PatientsContext.cs](PatientsContext.cs): the Entity Framework Core context, as in any other application.
- [LocalDatabase.cs](LocalDatabase.cs): only to run without Azure. Your application does not need it.
