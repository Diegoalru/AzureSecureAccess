using System.ComponentModel.DataAnnotations;
using AzureSecureAccess.SqlServer;
using Microsoft.EntityFrameworkCore;

/// <summary>
///     Joins both libraries: AzureSecureAccess opens the connection and Entity Framework Core uses it.
/// </summary>
internal sealed class PatientsDatabase(ISecureSqlConnectionFactory connections, ILoggerFactory loggerFactory)
{
    public async Task<PatientsContext> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = await connections.OpenAsync(cancellationToken);
        return new PatientsContext(new DbContextOptionsBuilder<PatientsContext>()
            // The context closes the connection when it is disposed.
            .UseSqlServer(connection, contextOwnsConnection: true)
            .UseLoggerFactory(loggerFactory)
            .Options);
    }
}

internal sealed class PatientsContext(DbContextOptions<PatientsContext> options) : DbContext(options)
{
    public DbSet<Patient> Patients => Set<Patient>();
}

internal sealed class Patient
{
    public int Id { get; init; }

    [MaxLength(100)]
    public required string Name { get; init; }

    // Always Encrypted rejects parameters whose length differs from the column's.
    [MaxLength(20)]
    public required string NationalId { get; init; }

    [MaxLength(200)]
    public required string Diagnosis { get; init; }
}
