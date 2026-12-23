using AzureSecureAccess.DependencyInjection;
using AzureSecureAccess.EntityFrameworkCore;
using AzureSecureAccess.SqlServer;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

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
        return options.UseSqlServer(sqlServerOptions).AddInterceptors(new SecureConnectionInterceptor(connections));
    }
}
