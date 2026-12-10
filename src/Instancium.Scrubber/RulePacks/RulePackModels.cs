namespace Instancium.Scrubber.RulePacks;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Instancium.Scrubber.Models;

/// <summary>
/// Configuration precedence tier for declarative JSON Rule Packs (<c>Default -&gt; Config -&gt; Policy</c>).
/// WHY TIERED: allows enterprise administrators to enforce mandatory <see cref="Policy"/> packs
/// that cannot be overridden or disabled by user-level <see cref="Config"/> packs.
/// </summary>
public enum RulePackPrecedence
{
    /// <summary>Built-in or baseline pack bundled with an application.</summary>
    Default = 0,

    /// <summary>User-configured pack loaded from <c>&lt;Config&gt;</c>.</summary>
    Config = 1,

    /// <summary>Mandatory enterprise pack loaded from <c>&lt;Policy&gt;</c> (highest precedence).</summary>
    Policy = 2
}

/// <summary>
/// Severity level for diagnostics emitted while parsing or validating a JSON Rule Pack.
/// </summary>
public enum RulePackDiagnosticSeverity
{
    /// <summary>Non-fatal warning (for example a skipped blank literal entry).</summary>
    Warning = 0,

    /// <summary>Validation error preventing a rule or pack from loading.</summary>
    Error = 1
}

/// <summary>
/// Structured diagnostic reported when a JSON Rule Pack fails schema, regex, or checksum validation.
/// </summary>
/// <param name="PackId">Pack identifier, if parsed.</param>
/// <param name="RuleId">Rule identifier associated with the issue, if applicable.</param>
/// <param name="Severity">Diagnostic severity.</param>
/// <param name="Message">Actionable explanation of the validation failure.</param>
public sealed record RulePackDiagnostic(
    string? PackId,
    string? RuleId,
    RulePackDiagnosticSeverity Severity,
    string Message);

/// <summary>
/// JSON DTO representing a single literal term inside a declarative Rule Pack.
/// </summary>
/// <param name="Value">Exact literal text to redact.</param>
/// <param name="TagPrefix">Placeholder category prefix.</param>
/// <param name="CaseSensitive">Whether literal matching is case-sensitive.</param>
public sealed record RulePackLiteralDefinition(
    string Value,
    string TagPrefix,
    bool CaseSensitive = false);

/// <summary>
/// JSON DTO representing a single regex rule inside a declarative Rule Pack.
/// </summary>
/// <param name="Id">Unique rule identifier within the pack.</param>
/// <param name="TagPrefix">Placeholder category prefix.</param>
/// <param name="Pattern">Regular expression compiled with mandatory <c>RegexOptions.NonBacktracking</c>.</param>
/// <param name="ContextKeywords">Optional keywords that must appear within <paramref name="WindowChars"/> of a match.</param>
/// <param name="WindowChars">Character radius searched around a match when <paramref name="ContextKeywords"/> is specified.</param>
/// <param name="Checksum">Optional checksum validator applied to each regex match.</param>
/// <param name="CaseSensitive">Whether regex matching is case-sensitive (defaults to <c>true</c>).</param>
public sealed record RulePackRuleDefinition(
    string Id,
    string TagPrefix,
    string Pattern,
    IReadOnlyList<string>? ContextKeywords = null,
    int WindowChars = 48,
    ChecksumDefinition? Checksum = null,
    bool CaseSensitive = true);

/// <summary>
/// JSON DTO representing a complete declarative Rule Pack file.
/// </summary>
/// <param name="PackId">Stable unique pack identifier.</param>
/// <param name="Version">Semantic version of the pack.</param>
/// <param name="Rules">Optional list of regex rules.</param>
/// <param name="Literals">Optional list of literal terms.</param>
public sealed record RulePackDefinition(
    string PackId,
    string Version,
    IReadOnlyList<RulePackRuleDefinition>? Rules = null,
    IReadOnlyList<RulePackLiteralDefinition>? Literals = null);

/// <summary>
/// Validated, pre-compiled regex rule ready for deterministic non-backtracking execution.
/// </summary>
public sealed class CompiledRule
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CompiledRule"/> class.
    /// </summary>
    /// <param name="ruleId">Fully qualified rule identifier.</param>
    /// <param name="tagPrefix">Normalized uppercase placeholder prefix.</param>
    /// <param name="regex">Compiled non-backtracking regex with hard match timeout.</param>
    /// <param name="contextKeywords">Optional context keywords required near the match.</param>
    /// <param name="windowChars">Character window radius around matches for keyword checks.</param>
    /// <param name="checksum">Optional checksum specification.</param>
    public CompiledRule(
        string ruleId,
        string tagPrefix,
        Regex regex,
        IReadOnlyList<string> contextKeywords,
        int windowChars,
        ChecksumDefinition? checksum)
    {
        RuleId = ruleId;
        TagPrefix = tagPrefix;
        Regex = regex;
        ContextKeywords = contextKeywords;
        WindowChars = windowChars;
        Checksum = checksum;
    }

    /// <summary>Gets the stable rule identifier.</summary>
    public string RuleId { get; }

    /// <summary>Gets the normalized uppercase placeholder category prefix.</summary>
    public string TagPrefix { get; }

    /// <summary>Gets the compiled anti-ReDoS regular expression.</summary>
    public Regex Regex { get; }

    /// <summary>Gets optional context keywords required near a match.</summary>
    public IReadOnlyList<string> ContextKeywords { get; }

    /// <summary>Gets the character radius searched around each match for <see cref="ContextKeywords"/>.</summary>
    public int WindowChars { get; }

    /// <summary>Gets the optional checksum definition validated on each match.</summary>
    public ChecksumDefinition? Checksum { get; }
}

/// <summary>
/// Validated, immutable Rule Pack compiled with anti-ReDoS regexes and normalized literals.
/// </summary>
public sealed class CompiledRulePack
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CompiledRulePack"/> class.
    /// </summary>
    /// <param name="packId">Stable unique pack identifier.</param>
    /// <param name="version">Pack version string.</param>
    /// <param name="precedence">Precedence tier (<c>Default</c>, <c>Config</c>, or <c>Policy</c>).</param>
    /// <param name="rules">Compiled regex rules.</param>
    /// <param name="literals">Normalized literal terms.</param>
    public CompiledRulePack(
        string packId,
        string version,
        RulePackPrecedence precedence,
        IReadOnlyList<CompiledRule> rules,
        IReadOnlyList<SessionLiteral> literals)
    {
        PackId = packId;
        Version = version;
        Precedence = precedence;
        Rules = rules;
        Literals = literals;
    }

    /// <summary>Gets the pack identifier.</summary>
    public string PackId { get; }

    /// <summary>Gets the pack version.</summary>
    public string Version { get; }

    /// <summary>Gets the precedence tier governing override order.</summary>
    public RulePackPrecedence Precedence { get; }

    /// <summary>Gets the compiled regex rules in this pack.</summary>
    public IReadOnlyList<CompiledRule> Rules { get; }

    /// <summary>Gets the normalized literal terms in this pack.</summary>
    public IReadOnlyList<SessionLiteral> Literals { get; }
}

/// <summary>
/// Outcome of loading and validating a JSON Rule Pack without throwing on malformed user input.
/// </summary>
/// <param name="Pack">Compiled pack when validation succeeded without errors; otherwise <c>null</c>.</param>
/// <param name="Diagnostics">All warnings and errors collected during parsing and compilation.</param>
public sealed record RulePackLoadResult(
    CompiledRulePack? Pack,
    IReadOnlyList<RulePackDiagnostic> Diagnostics)
{
    /// <summary>
    /// Gets a value indicating whether the pack loaded cleanly with zero error diagnostics.
    /// </summary>
    public bool IsSuccess => Pack is not null;
}