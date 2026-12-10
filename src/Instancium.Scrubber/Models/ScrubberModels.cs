namespace Instancium.Scrubber.Models;

using System.Collections.Generic;

/// <summary>
/// Identifies the origin of a detected sensitive span so UI inspectors and audit logs
/// can distinguish built-in detectors, declarative Rule Packs, C# extensions, and session literals.
/// </summary>
public enum DetectionSource
{
    /// <summary>Detected by a universal built-in detector.</summary>
    BuiltIn = 0,

    /// <summary>Detected by a declarative JSON Rule Pack.</summary>
    RulePack = 1,

    /// <summary>Detected by a custom C# <c>IScrubberDetector</c> extension.</summary>
    CustomDetector = 2,

    /// <summary>Detected from an ad-hoc or Pass-2 NER literal registered in the active session.</summary>
    SessionLiteral = 3
}

/// <summary>
/// Parametric checksum definition used by declarative JSON Rule Packs and <c>IChecksumValidator</c>.
/// WHY STRONGLY TYPED: avoids untyped dictionary casting while supporting <c>luhn</c>, <c>mod97</c>,
/// and multi-digit <c>weighted_mod</c> national or corporate identifiers without modifying Core.
/// </summary>
/// <param name="Algorithm">Validator identifier (for example <c>luhn</c>, <c>mod97</c>, or <c>weighted_mod</c>).</param>
/// <param name="Weights">Positional integer weights for <c>weighted_mod</c> evaluation.</param>
/// <param name="Modulo">Primary divisor for <c>weighted_mod</c>.</param>
/// <param name="SecondaryModulo">Optional secondary divisor applied to the primary remainder.</param>
/// <param name="InvertRemainder">When <c>true</c>, computes <c>(Modulo - remainder) % Modulo</c> before comparison.</param>
/// <param name="CheckDigitIndex">Zero-based digit index of the control digit within the extracted digits.</param>
/// <param name="AdditionalChecks">Optional chained checksum definitions for multi-digit control suffixes.</param>
public sealed record ChecksumDefinition(
    string Algorithm,
    IReadOnlyList<int>? Weights = null,
    int? Modulo = null,
    int? SecondaryModulo = null,
    bool InvertRemainder = false,
    int? CheckDigitIndex = null,
    IReadOnlyList<ChecksumDefinition>? AdditionalChecks = null);

/// <summary>
/// Raw candidate span emitted by a detector prior to deterministic overlap resolution and placeholder minting.
/// </summary>
/// <param name="RuleId">Stable identifier of the rule or detector that produced the match.</param>
/// <param name="TagPrefix">Uppercase placeholder category prefix (for example <c>EMAIL</c>, <c>JWT</c>, <c>TAX_ID</c>).</param>
/// <param name="StartIndex">Zero-based character offset in the original input string.</param>
/// <param name="Length">Character length of the matched span.</param>
/// <param name="Source">Origin layer of the detection.</param>
/// <param name="Priority">Tie-breaking priority when overlapping candidates have equal length (higher wins).</param>
public sealed record DetectionCandidate(
    string RuleId,
    string TagPrefix,
    int StartIndex,
    int Length,
    DetectionSource Source,
    int Priority = 0);

/// <summary>
/// Single resolved and redacted span recorded during scrubbing for visual X-Ray review and auditing.
/// </summary>
/// <param name="RuleId">Identifier of the rule that triggered redaction.</param>
/// <param name="TagPrefix">Normalized category prefix embedded in <paramref name="Placeholder"/>.</param>
/// <param name="Placeholder">Deterministic replacement token inserted into <see cref="ScrubResult.SanitizedText"/>.</param>
/// <param name="StartIndex">Zero-based character offset in the original input string.</param>
/// <param name="Length">Character length of the original matched span.</param>
/// <param name="Source">Origin layer of the detection.</param>
public sealed record RedactedSpan(
    string RuleId,
    string TagPrefix,
    string Placeholder,
    int StartIndex,
    int Length,
    DetectionSource Source);

/// <summary>
/// Output of a deterministic scrub pass containing sanitized text and ordered non-overlapping redacted spans.
/// </summary>
/// <param name="SanitizedText">Input text with all resolved sensitive spans replaced by placeholders.</param>
/// <param name="Spans">Ordered list of non-overlapping redacted spans.</param>
public sealed record ScrubResult(
    string SanitizedText,
    IReadOnlyList<RedactedSpan> Spans);

/// <summary>
/// Classifies placeholder integrity anomalies detected while rehydrating an external LLM response.
/// </summary>
public enum RehydrateIssueKind
{
    /// <summary>The text contained a placeholder-shaped token not present in the active RAM session map.</summary>
    UnknownPlaceholder = 0,

    /// <summary>A placeholder minted in the active RAM session was omitted from the rehydrated text.</summary>
    MissingExpectedPlaceholder = 1
}

/// <summary>
/// Single diagnostic item explaining a mutated, hallucinated, or dropped placeholder during rehydration.
/// </summary>
/// <param name="Placeholder">The affected placeholder token.</param>
/// <param name="Kind">Classification of the anomaly.</param>
/// <param name="Message">Human-readable diagnostic description.</param>
public sealed record RehydrateDiagnostic(
    string Placeholder,
    RehydrateIssueKind Kind,
    string Message);

/// <summary>
/// Result of restoring original sensitive values from the RAM-only session map into external output.
/// </summary>
/// <param name="RestoredText">Text with all recognized placeholders replaced by their original values.</param>
/// <param name="RestoredCount">Total number of placeholder occurrences restored.</param>
/// <param name="Diagnostics">Integrity warnings for unknown/mutated or missing placeholders.</param>
public sealed record RehydrateResult(
    string RestoredText,
    int RestoredCount,
    IReadOnlyList<RehydrateDiagnostic> Diagnostics)
{
    /// <summary>
    /// Gets a value indicating whether any placeholder anomalies were detected during rehydration.
    /// </summary>
    public bool HasIssues => Diagnostics.Count > 0;
}

/// <summary>
/// Literal term registered in a Rule Pack or active session (for example from ad-hoc user input
/// or Pass-2 local LLM NER extraction) for exact deterministic redaction.
/// </summary>
/// <param name="Value">Exact literal text to redact.</param>
/// <param name="TagPrefix">Placeholder category prefix (for example <c>PERSON</c>, <c>ORG</c>, <c>PROJECT</c>).</param>
/// <param name="CaseSensitive">Whether literal matching is case-sensitive.</param>
public sealed record SessionLiteral(
    string Value,
    string TagPrefix,
    bool CaseSensitive = false);