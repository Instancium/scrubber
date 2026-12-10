namespace Instancium.Scrubber.Contracts;

using System.Collections.Generic;
using System.Threading;
using Instancium.Scrubber.Models;

/// <summary>
/// Extension hook for pluggable deterministic checksum validators (built-in <c>luhn</c>,
/// <c>mod97</c>, <c>weighted_mod</c>, or custom corporate/regional algorithms in C#).
/// </summary>
public interface IChecksumValidator
{
    /// <summary>
    /// Gets the case-insensitive algorithm identifier referenced by Rule Packs (for example <c>luhn</c>).
    /// </summary>
    string AlgorithmName { get; }

    /// <summary>
    /// Validates whether <paramref name="candidate"/> satisfies the checksum algorithm.
    /// </summary>
    /// <param name="candidate">Raw matched token text.</param>
    /// <param name="definition">Optional parametric checksum parameters from a Rule Pack.</param>
    /// <returns><c>true</c> if the checksum is valid; otherwise <c>false</c>.</returns>
    bool IsValid(string candidate, ChecksumDefinition? definition = null);
}

/// <summary>
/// Extension hook for pluggable deterministic secret or PII detectors following the Vectra Pattern.
/// Implementations must be stateless, thread-safe, and free of I/O or AI dependencies.
/// </summary>
public interface IScrubberDetector
{
    /// <summary>
    /// Gets the unique identifier of this detector.
    /// </summary>
    string DetectorId { get; }

    /// <summary>
    /// Gets the default tie-breaking priority applied when overlapping spans have identical length.
    /// </summary>
    int Priority { get; }

    /// <summary>
    /// Scans <paramref name="input"/> and appends raw candidate matches into <paramref name="candidates"/>.
    /// </summary>
    /// <param name="input">Raw source text to inspect.</param>
    /// <param name="candidates">Mutable sink receiving detected candidate spans.</param>
    /// <param name="cancellationToken">A token to cancel scanning.</param>
    void Detect(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken = default);
}