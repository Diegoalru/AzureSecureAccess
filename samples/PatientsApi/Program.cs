using System.ComponentModel.DataAnnotations;
using AzureSecureAccess.Authentication;
using AzureSecureAccess.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

if (builder.Environment.IsDevelopment())
{
    // Without a database in the configuration, use the local one.
    if (!builder.Configuration.GetSection("Database").Exists())
        await builder.UseLocalDatabaseAsync();
}
else
{
    // In Azure: no passwords or secrets to keep. In development, the default identity is your own, from "az login".
    builder.Services.AddSingleton<ICredentialProvider>(_ => new ManagedIdentityCredentialProvider());
}

// Reads Database:ConnectionString, or Database:KeyVaultName and Database:ConnectionStringSecretName.
builder.Services.AddSecureDbContext<PatientsContext>(options =>
{
    builder.Configuration.GetSection("Database").Bind(options);
    options.WarmUpOnStart = true; // The first request does not wait for the sign-in to Azure.
});
builder.Services.AddHealthChecks().AddSecureDbContextCheck<PatientsContext>();
builder.Services.AddProblemDetails();
builder.Services.AddValidation();

var app = builder.Build();
// In development, the default error page shows the details instead.
if (!app.Environment.IsDevelopment())
    app.UseExceptionHandler();

// Says in the log what is missing, e.g. a permission, instead of waiting for the first request to fail.
var diagnosis = await app.Services
    .GetRequiredKeyedService<ISecureSqlConnectionFactory>(typeof(PatientsContext).FullName).DiagnoseAsync();
if (!diagnosis.Succeeded)
    app.Logger.LogError("The database is not ready:\n{Diagnosis}", diagnosis);

// Answers only "Healthy" or "Unhealthy". The reason goes to the log.
app.MapHealthChecks("/health");

// The sample has no sign-in: anyone who reaches it can read the data. Add authentication before storing real data.
app.MapPost("/patients", async (NewPatient request, PatientsContext context, CancellationToken cancellationToken) =>
{
    var patient = new Patient { Name = request.Name, NationalId = request.NationalId, Diagnosis = request.Diagnosis };
    context.Add(patient);
    try
    {
        await context.SaveChangesAsync(cancellationToken);
    }
    // The database compares encrypted values, so it finds duplicates without reading them.
    catch (DbUpdateException ex) when (ex.InnerException is SqlException { Number: 2627 })
    {
        return Results.Problem("A patient with that national id already exists.", statusCode: StatusCodes.Status409Conflict);
    }

    return Results.Created($"/patients/{patient.Id}", patient);
});

app.MapGet("/patients/{id:int}", async (int id, PatientsContext context, CancellationToken cancellationToken) =>
{
    return await context.Patients.FindAsync([id], cancellationToken) is { } patient ? Results.Ok(patient) : Results.NotFound();
});

// A POST, because addresses end up in logs and the national id is confidential.
app.MapPost("/patients/search", async (PatientSearch request, PatientsContext context, CancellationToken cancellationToken) =>
{
    var patient = await context.Patients.SingleOrDefaultAsync(p => p.NationalId == request.NationalId, cancellationToken);
    return patient is null ? Results.NotFound() : Results.Ok(patient);
});

app.Run();

// Public because validation only reads public types.
public sealed record NewPatient(
    [Required, MaxLength(100)] string Name,
    [Required, MaxLength(20)] string NationalId,
    [Required, MaxLength(200)] string Diagnosis);

public sealed record PatientSearch([Required, MaxLength(20)] string NationalId);
