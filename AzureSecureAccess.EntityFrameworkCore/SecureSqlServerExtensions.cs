using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.EntityFrameworkCore;
using AzureSecureAccess.SqlServer;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

// Conventional namespace, so the methods show up without an extra using.
namespace Microsoft.EntityFrameworkCore;

/// <summary>
///     Connects Entity Framework Core contexts with AzureSecureAccess.
/// </summary>
public static class SecureSqlServerExtensions
{
    /// <summary>
    ///     Registers a context with its own connection, configured as in <c>AddSecureSqlConnection</c>.
    /// </summary>
    /// <remarks>
    ///     The connection is also available as a keyed <see cref="ISecureSqlConnectionFactory" />, e.g. to call
    ///     <c>DiagnoseAsync</c>. Its key is <c>typeof(TContext).FullName</c>.
    /// </remarks>
    /// <param name="services">Services of the application.</param>
    /// <param name="configure">Where the connection string is.</param>
    /// <param name="sqlServerOptions">The usual options of <c>UseSqlServer</c>, e.g. <c>EnableRetryOnFailure</c>.</param>
    public static IServiceCollection AddSecureDbContext<TContext>(this IServiceCollection services,
        Action<SecureSqlConnectionOptions> configure, Action<SqlServerDbContextOptionsBuilder>? sqlServerOptions = null)
        where TContext : DbContext
    {
        // Keyed, so it does not take the place of a connection the application registers without a name.
        var name = typeof(TContext).FullName!;
        services.AddSecureSqlConnection(name, configure);
        return services.AddDbContext<TContext>((sp, options) => options.UseSqlServer(
            sp.GetRequiredKeyedService<ISecureSqlConnectionFactory>(name), sqlServerOptions));
    }

    /// <summary>
    ///     Checks that the connection of a context registered with <see cref="AddSecureDbContext{TContext}" /> opens and
    ///     answers a query.
    /// </summary>
    /// <param name="builder">Result of <c>AddHealthChecks</c>.</param>
    /// <param name="name">Name of the check. By default, the one of the context.</param>
    /// <param name="failureStatus">Status when it fails. <see cref="HealthStatus.Unhealthy" /> by default.</param>
    /// <param name="tags">Tags to filter checks.</param>
    /// <param name="timeout">Longest time it can take. By default, only the timeouts of the connection apply.</param>
    public static IHealthChecksBuilder AddSecureDbContextCheck<TContext>(this IHealthChecksBuilder builder,
        string? name = null, HealthStatus? failureStatus = null, IEnumerable<string>? tags = null, TimeSpan? timeout = null)
        where TContext : DbContext
        => builder.AddSecureSqlConnectionCheck(typeof(TContext).FullName!, name ?? typeof(TContext).Name, failureStatus, tags, timeout);

    /// <summary>
    ///     Connects the context with <paramref name="connections" />. Use it with <c>AddDbContextFactory</c>,
    ///     <c>AddDbContextPool</c> or a connection registered with <c>AddSecureSqlConnection</c>.
    /// </summary>
    /// <remarks>
    ///     The connection has no connection string until Entity Framework Core opens it. To use it directly, call
    ///     <c>Database.OpenConnectionAsync()</c> first.
    /// </remarks>
    public static DbContextOptionsBuilder UseSqlServer(this DbContextOptionsBuilder options,
        ISecureSqlConnectionFactory connections, Action<SqlServerDbContextOptionsBuilder>? sqlServerOptions = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(connections);
        ((IDbContextOptionsBuilderInfrastructure)options).AddOrUpdateExtension(new SecureAccessOptionsExtension());
        return options.UseSqlServer(sqlServerOptions).AddInterceptors(new SecureConnectionInterceptor(connections));
    }

    /// <summary>
    ///     Never sends the values of this property to SQL Server without encryption, even if the server says that the
    ///     column is not encrypted.
    /// </summary>
    /// <remarks>
    ///     It does not encrypt the column: create it with Always Encrypted. If it is not, saving or filtering by it fails
    ///     before sending the value. So does comparing it with a constant, which would travel inside the SQL text. Only for
    ///     contexts registered with <see cref="AddSecureDbContext{TContext}" /> or connected with an
    ///     <see cref="ISecureSqlConnectionFactory" />. Queries you write in SQL, e.g. with <c>FromSql</c>, are not covered.
    /// </remarks>
    public static PropertyBuilder<TProperty> RequireEncryption<TProperty>(this PropertyBuilder<TProperty> property)
    {
        ArgumentNullException.ThrowIfNull(property);
        return property.HasAnnotation(ForcedEncryptionConvention.Annotation, true);
    }

    /// <inheritdoc cref="RequireEncryption{TProperty}(PropertyBuilder{TProperty})" />
    public static ComplexTypePropertyBuilder<TProperty> RequireEncryption<TProperty>(this ComplexTypePropertyBuilder<TProperty> property)
    {
        ArgumentNullException.ThrowIfNull(property);
        return property.HasAnnotation(ForcedEncryptionConvention.Annotation, true);
    }
}
