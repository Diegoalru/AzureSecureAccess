using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

internal sealed class PatientsContext(DbContextOptions<PatientsContext> options) : DbContext(options)
{
    public DbSet<Patient> Patients => Set<Patient>();

    // If a column is not encrypted in the database, these values are never sent.
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Patient>().Property(p => p.NationalId).RequireEncryption();
        modelBuilder.Entity<Patient>().Property(p => p.Diagnosis).RequireEncryption();
    }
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
