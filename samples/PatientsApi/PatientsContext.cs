using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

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
