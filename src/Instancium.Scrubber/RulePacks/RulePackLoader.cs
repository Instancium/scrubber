namespace Instancium.Scrubber.RulePacks;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Instancium.Scrubber.Checksums;
using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Models;
using Instancium.Scrubber.Session;

/// <summary>
/// Parses, validates, and compiles declarative JSON Rule Packs with mandatory anti-ReDoS
/// (<see cref="RegexOptions.NonBacktracking"/> + per-rule timeout) and checksum verification.
/// WHY NON-THROWING RESULT: malformed or unsupported user/admin packs must produce structured
/// diagnostics at load time rather than crashing the host application.
/// </summary>
public sealed class RulePackLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private readonly ScrubberOptions _options;
    private readonly ChecksumRegistry _checksums;

    /// <summary>
    /// Initializes a new instance of the <see cref="RulePackLoader"/> class.
    /// </summary>
    /// <param name="options">Optional validated scrubber options supplying regex timeout bounds.</param>
    /// <param name="checksums">Optional checksum registry used to validate rule checksum algorithms.</param>
    public RulePackLoader(ScrubberOptions? options = null, ChecksumRegistry? checksums = null)
    {
        _options = options ?? new ScrubberOptions();
        _options.Validate();
        _checksums = checksums ?? new ChecksumRegistry();
    }

    /// <summary>
    /// Parses and validates a declarative JSON Rule Pack payload.
    /// </summary>
    /// <param name="json">Raw JSON text representing a <see cref="RulePackDefinition"/>.</param>
    /// <param name="precedence">Precedence tier assigned to the pack.</param>
    /// <returns>A <see cref="RulePackLoadResult"/> carrying either the compiled pack or structured diagnostics.</returns>
    public RulePackLoadResult LoadFromJson(
        string json,
        RulePackPrecedence precedence = RulePackPrecedence.Config)
    {
        var diagnostics = new List<RulePackDiagnostic>();

        if (string.IsNullOrWhiteSpace(json))
        {
            diagnostics.Add(new RulePackDiagnostic(
                null,
                null,
                RulePackDiagnosticSeverity.Error,
                "Rule pack JSON content must not be empty."));
            return new RulePackLoadResult(null, diagnostics);
        }

        RulePackDefinition? definition;
        try
        {
            definition = JsonSerializer.Deserialize<RulePackDefinition>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            diagnostics.Add(new RulePackDiagnostic(
                null,
                null,
                RulePackDiagnosticSeverity.Error,
                $"Invalid JSON syntax in rule pack: {ex.Message}"));
            return new RulePackLoadResult(null, diagnostics);
        }

        if (definition is null)
        {
            diagnostics.Add(new RulePackDiagnostic(
                null,
                null,
                RulePackDiagnosticSeverity.Error,
                "Rule pack JSON deserialized to null."));
            return new RulePackLoadResult(null, diagnostics);
        }

        return CompileDefinition(definition, precedence, diagnostics);
    }

    /// <summary>
    /// Merges multiple compiled packs honoring <c>Default -&gt; Config -&gt; Policy</c> precedence.
    /// When two packs share the same <see cref="CompiledRulePack.PackId"/>, the higher-precedence
    /// pack wins so <see cref="RulePackPrecedence.Policy"/> packs can never be overridden by user config.
    /// </summary>
    /// <param name="packs">Candidate compiled packs.</param>
    /// <returns>Deterministically ordered effective packs.</returns>
    public static IReadOnlyList<CompiledRulePack> MergeByPrecedence(IEnumerable<CompiledRulePack> packs)
    {
        ArgumentNullException.ThrowIfNull(packs);

        var resolved = new Dictionary<string, CompiledRulePack>(StringComparer.OrdinalIgnoreCase);

        foreach (CompiledRulePack pack in packs)
        {
            if (pack is null)
            {
                continue;
            }

            if (!resolved.TryGetValue(pack.PackId, out CompiledRulePack? existing)
                || pack.Precedence >= existing.Precedence)
            {
                resolved[pack.PackId] = pack;
            }
        }

        return resolved.Values
            .OrderByDescending(p => p.Precedence)
            .ThenBy(p => p.PackId, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private RulePackLoadResult CompileDefinition(
        RulePackDefinition definition,
        RulePackPrecedence precedence,
        List<RulePackDiagnostic> diagnostics)
    {
        string packId = definition.PackId?.Trim() ?? string.Empty;
        string version = string.IsNullOrWhiteSpace(definition.Version) ? "1.0.0" : definition.Version.Trim();

        if (packId.Length == 0)
        {
            diagnostics.Add(new RulePackDiagnostic(
                null,
                null,
                RulePackDiagnosticSeverity.Error,
                "Rule pack requires a non-empty 'packId'."));
        }

        var compiledRules = new List<CompiledRule>();
        var seenRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (definition.Rules is { Count: > 0 })
        {
            for (int i = 0; i < definition.Rules.Count; i++)
            {
                CompileRule(packId, definition.Rules[i], seenRuleIds, compiledRules, diagnostics);
            }
        }

        var compiledLiterals = new List<SessionLiteral>();
        if (definition.Literals is { Count: > 0 })
        {
            for (int i = 0; i < definition.Literals.Count; i++)
            {
                RulePackLiteralDefinition? literal = definition.Literals[i];
                if (literal is null || string.IsNullOrWhiteSpace(literal.Value))
                {
                    diagnostics.Add(new RulePackDiagnostic(
                        packId,
                        null,
                        RulePackDiagnosticSeverity.Warning,
                        $"Skipped empty literal entry at index {i}."));
                    continue;
                }

                string normalizedPrefix = ScrubSession.NormalizeTagPrefix(literal.TagPrefix);
                compiledLiterals.Add(new SessionLiteral(
                    literal.Value.Trim(),
                    normalizedPrefix,
                    literal.CaseSensitive));
            }
        }

        bool hasErrors = diagnostics.Any(d => d.Severity == RulePackDiagnosticSeverity.Error);
        if (hasErrors)
        {
            return new RulePackLoadResult(null, diagnostics);
        }

        var pack = new CompiledRulePack(packId, version, precedence, compiledRules, compiledLiterals);
        return new RulePackLoadResult(pack, diagnostics);
    }

    private void CompileRule(
        string packId,
        RulePackRuleDefinition? rule,
        HashSet<string> seenRuleIds,
        List<CompiledRule> compiledRules,
        List<RulePackDiagnostic> diagnostics)
    {
        if (rule is null)
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                null,
                RulePackDiagnosticSeverity.Error,
                "Rule pack contains a null rule entry."));
            return;
        }

        string ruleId = rule.Id?.Trim() ?? string.Empty;
        if (ruleId.Length == 0)
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                null,
                RulePackDiagnosticSeverity.Error,
                "Each rule requires a non-empty 'id'."));
            return;
        }

        if (!seenRuleIds.Add(ruleId))
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Duplicate rule id '{ruleId}' within pack '{packId}'."));
            return;
        }

        if (string.IsNullOrWhiteSpace(rule.Pattern))
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' requires a non-empty 'pattern'."));
            return;
        }

        if (rule.WindowChars < 0 || rule.WindowChars > 4_096)
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' windowChars must be between 0 and 4096."));
            return;
        }

        if (rule.Checksum is not null && !ValidateChecksum(packId, ruleId, rule.Checksum, diagnostics))
        {
            return;
        }

        RegexOptions regexOptions = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;
        if (!rule.CaseSensitive)
        {
            regexOptions |= RegexOptions.IgnoreCase;
        }

        Regex compiled;
        try
        {
            compiled = new Regex(rule.Pattern, regexOptions, _options.RegexTimeout);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' pattern rejected by anti-ReDoS NonBacktracking compiler: {ex.Message}"));
            return;
        }

        string[] keywords = rule.ContextKeywords is { Count: > 0 }
            ? rule.ContextKeywords
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Select(k => k.Trim())
                .ToArray()
            : Array.Empty<string>();

        string normalizedPrefix = ScrubSession.NormalizeTagPrefix(rule.TagPrefix);
        string qualifiedId = $"{packId}:{ruleId}";
        compiledRules.Add(new CompiledRule(
            qualifiedId,
            normalizedPrefix,
            compiled,
            keywords,
            rule.WindowChars,
            rule.Checksum));
    }

    private bool ValidateChecksum(
        string packId,
        string ruleId,
        ChecksumDefinition checksum,
        List<RulePackDiagnostic> diagnostics)
    {
        if (string.IsNullOrWhiteSpace(checksum.Algorithm))
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' checksum requires a non-empty 'algorithm'."));
            return false;
        }

        if (_checksums.Resolve(checksum.Algorithm) is null)
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' references unknown checksum algorithm '{checksum.Algorithm}'."));
            return false;
        }

        if (string.Equals(checksum.Algorithm.Trim(), "weighted_mod", StringComparison.OrdinalIgnoreCase)
            && !WeightedModChecksumValidator.TryValidateDefinition(checksum, out string? error))
        {
            diagnostics.Add(new RulePackDiagnostic(
                packId,
                ruleId,
                RulePackDiagnosticSeverity.Error,
                $"Rule '{ruleId}' invalid checksum: {error}"));
            return false;
        }

        return true;
    }
}