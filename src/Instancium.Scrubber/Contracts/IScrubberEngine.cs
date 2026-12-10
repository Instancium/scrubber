namespace Instancium.Scrubber.Contracts;

using System.Threading;
using Instancium.Scrubber.Models;

/// <summary>
/// Root deterministic scrubbing engine coordinating built-in detectors, loaded JSON Rule Packs,
/// custom C# detectors, and RAM-only tokenization sessions.
/// </summary>
public interface IScrubberEngine
{
    /// <summary>
    /// Creates a new isolated RAM-only <see cref="IScrubSession"/> configured with this engine's options.
    /// </summary>
    /// <returns>A caller-disposable <see cref="IScrubSession"/>.</returns>
    IScrubSession CreateSession();

    /// <summary>
    /// Scans <paramref name="input"/> deterministically and replaces all resolved sensitive spans
    /// with placeholders. When <paramref name="session"/> is omitted, an ephemeral session is used
    /// for this call and discarded immediately after scrubbing.
    /// </summary>
    /// <param name="input">Raw source text.</param>
    /// <param name="session">Optional caller-owned RAM-only session enabling reversible rehydration.</param>
    /// <param name="cancellationToken">A token to cancel scanning.</param>
    /// <returns>Sanitized text and ordered non-overlapping redacted spans.</returns>
    ScrubResult Scrub(
        string input,
        IScrubSession? session = null,
        CancellationToken cancellationToken = default);
}