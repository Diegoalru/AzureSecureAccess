using System.Diagnostics.Metrics;
using AzureSecureAccess.Observability;

namespace AzureSecureAccess.Tests.Observability;

/// <summary>
///     Collects what the current test measures. Others run at the same time and share the instruments.
/// </summary>
internal sealed class MetricsRecorder : IDisposable
{
    private static readonly AsyncLocal<MetricsRecorder?> Current = new();

    private readonly MeterListener _listener = new();
    private readonly List<string> _entries = [];

    public MetricsRecorder()
    {
        Current.Value = this;
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == Metrics.MeterName)
                listener.EnableMeasurementEvents(instrument);
        };
        _listener.SetMeasurementEventCallback<long>((instrument, _, tags, _) => Add(instrument, tags));
        _listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
        {
            Assert.InRange(value, 0, 60);
            Add(instrument, tags);
        });
        _listener.Start();
    }

    /// <summary>
    ///     One per measurement: the last part of its name and the values of its tags.
    /// </summary>
    public IReadOnlyList<string> Entries
    {
        get { lock (_entries) return [.. _entries]; }
    }

    public void Dispose() => _listener.Dispose();

    private void Add(Instrument instrument, ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        if (Current.Value != this)
            return;
        var entry = instrument.Name["azure_secure_access.".Length..];
        foreach (var tag in tags)
            entry += $" {tag.Key}={tag.Value}";
        lock (_entries)
            _entries.Add(entry);
    }
}
