namespace Instancium.Scrubber.Contracts;

using System;
using System.Collections.Generic;
using Instancium.Scrubber.Models;

/// <summary>
/// Strictly RAM-only reversible tokenization session mapping sensitive values to deterministic
/// placeholders for the lifetime of an Airlock or scrubbing workflow.
/// WHY RAM-ONLY: original secrets must never be serialized to disk, logs, or telemetry; disposing
/// or clearing the session immediately purges the in-memory replacement table.
/// </summary>
public interface IScrubSession : IDisposable
{
    /// <summary>
    /// Gets the number of unique sensitive values currently mapped in this session.
    /// </summary>
    int MappingCount { get; }

    /// <summary>
    /// Returns the existing placeholder for <paramref name="originalValue"/> under <paramref name="tagPrefix"/>,
    /// or mints and stores a new sequential placeholder if not yet seen in this session.
    /// </summary>
    /// <param name="tagPrefix">Category prefix (for example <c>EMAIL</c> or <c>PERSON</c>).</param>
    /// <param name="originalValue">Exact original sensitive text.</param>
    /// <returns>The deterministic placeholder token (for example <c>[EMAIL_1]</c>).</returns>
    string GetOrAddPlaceholder(string tagPrefix, string originalValue);

    /// <summary>
    /// Attempts to resolve a minted placeholder back to its original sensitive value.
    /// </summary>
    /// <param name="placeholder">The placeholder token to look up.</param>
    /// <param name="originalValue">When this method returns <c>true</c>, contains the original value.</param>
    /// <returns><c>true</c> if the placeholder exists in this session; otherwise <c>false</c>.</returns>
    bool TryGetOriginalValue(string placeholder, out string? originalValue);

    /// <summary>
    /// Returns a point-in-time read-only snapshot of all <c>Placeholder -&gt; OriginalValue</c> mappings.
    /// </summary>
    /// <returns>Immutable dictionary copy of current mappings.</returns>
    IReadOnlyDictionary<string, string> GetMappingsSnapshot();

    /// <summary>
    /// Registers an ad-hoc or NER-extracted literal term to be redacted deterministically
    /// on subsequent scrub passes using this session.
    /// </summary>
    /// <param name="value">Exact literal text to redact.</param>
    /// <param name="tagPrefix">Placeholder category prefix.</param>
    /// <param name="caseSensitive">Whether matching should be case-sensitive.</param>
    void AddLiteral(string value, string tagPrefix, bool caseSensitive = false);

    /// <summary>
    /// Registers a batch of session literals (for example entities extracted by Pass-2 local NER).
    /// </summary>
    /// <param name="literals">Ordered literal definitions to register.</param>
    void AddLiterals(IEnumerable<SessionLiteral> literals);

    /// <summary>
    /// Returns a point-in-time snapshot of all literals registered in this session.
    /// </summary>
    /// <returns>Read-only list of registered session literals.</returns>
    IReadOnlyList<SessionLiteral> GetLiteralsSnapshot();

    /// <summary>
    /// Restores original sensitive values into <paramref name="text"/> using the RAM-only map
    /// and reports diagnostics for any unknown/mutated or missing placeholders.
    /// </summary>
    /// <param name="text">Response text returned by an external or frontier LLM.</param>
    /// <returns>The restored text along with restoration counts and integrity diagnostics.</returns>
    RehydrateResult Rehydrate(string text);

    /// <summary>
    /// Immediately purges all placeholder mappings, counters, and registered literals from RAM.
    /// </summary>
    void Clear();
}