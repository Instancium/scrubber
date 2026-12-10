namespace Instancium.Scrubber.RulePacks;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using Instancium.Scrubber.Checksums;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Executes a <see cref="CompiledRulePack"/> as a standard <see cref="IScrubberDetector"/>,
/// enforcing context-keyword windows, parametric checksums, and literal matching.
/// </summary>
public sealed class RulePackDetector : IScrubberDetector
{
    private readonly CompiledRulePack _pack;
    private readonly ChecksumRegistry _checksums;

    /// <summary>
    /// Initializes a new instance of the <see cref="RulePackDetector"/> class.
    /// </summary>
    /// <param name="pack">Validated, pre-compiled Rule Pack.</param>
    /// <param name="checksums">Checksum registry evaluating rule checksums.</param>
    public RulePackDetector(CompiledRulePack pack, ChecksumRegistry checksums)
    {
        ArgumentNullException.ThrowIfNull(pack);
        ArgumentNullException.ThrowIfNull(checksums);
        _pack = pack;
        _checksums = checksums;
        DetectorId = $"rulepack:{pack.PackId}";
        Priority = 100 + ((int)pack.Precedence * 20);
    }

    /// <inheritdoc />
    public string DetectorId { get; }

    /// <inheritdoc />
    public int Priority { get; }

    /// <inheritdoc />
    public void Detect(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(candidates);

        if (input.Length == 0)
        {
            return;
        }

        for (int i = 0; i < _pack.Rules.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RunRule(_pack.Rules[i], input, candidates, cancellationToken);
        }

        if (_pack.Literals.Count > 0)
        {
            DetectLiterals(
                input,
                _pack.Literals,
                ruleIdPrefix: $"{DetectorId}:literal",
                source: DetectionSource.RulePack,
                priority: Priority + 5,
                candidates,
                cancellationToken);
        }
    }

    /// <summary>
    /// Shared boundary-aware literal scanner used by both Rule Pack literals and session/NER literals.
    /// WHY BOUNDARY-AWARE: prevents short literal terms from matching substrings inside unrelated words
    /// while still allowing punctuation-bounded tokens (such as contract codes) to match reliably.
    /// </summary>
    internal static void DetectLiterals(
        string input,
        IReadOnlyList<SessionLiteral> literals,
        string ruleIdPrefix,
        DetectionSource source,
        int priority,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        for (int i = 0; i < literals.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SessionLiteral literal = literals[i];
            if (string.IsNullOrEmpty(literal.Value))
            {
                continue;
            }

            StringComparison comparison = literal.CaseSensitive
                ? StringComparison.Ordinal
                : StringComparison.OrdinalIgnoreCase;

            bool checkLeftBoundary = char.IsLetterOrDigit(literal.Value[0]);
            bool checkRightBoundary = char.IsLetterOrDigit(literal.Value[^1]);

            int searchIndex = 0;
            while (searchIndex <= input.Length - literal.Value.Length)
            {
                int foundAt = input.IndexOf(literal.Value, searchIndex, comparison);
                if (foundAt < 0)
                {
                    break;
                }

                int endIndex = foundAt + literal.Value.Length;
                bool leftOk = !checkLeftBoundary || foundAt == 0 || !char.IsLetterOrDigit(input[foundAt - 1]);
                bool rightOk = !checkRightBoundary || endIndex >= input.Length || !char.IsLetterOrDigit(input[endIndex]);

                if (leftOk && rightOk)
                {
                    candidates.Add(new DetectionCandidate(
                        RuleId: ruleIdPrefix,
                        TagPrefix: literal.TagPrefix,
                        StartIndex: foundAt,
                        Length: literal.Value.Length,
                        Source: source,
                        Priority: priority));
                }

                searchIndex = foundAt + 1;
            }
        }
    }

    private void RunRule(
        CompiledRule rule,
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in rule.Regex.Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!match.Success || match.Length == 0)
                {
                    continue;
                }

                if (rule.ContextKeywords.Count > 0
                    && !HasContextKeyword(input, match.Index, match.Length, rule.WindowChars, rule.ContextKeywords))
                {
                    continue;
                }

                if (rule.Checksum is not null && !_checksums.Validate(match.Value, rule.Checksum))
                {
                    continue;
                }

                candidates.Add(new DetectionCandidate(
                    RuleId: rule.RuleId,
                    TagPrefix: rule.TagPrefix,
                    StartIndex: match.Index,
                    Length: match.Length,
                    Source: DetectionSource.RulePack,
                    Priority: Priority));
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Hard anti-ReDoS timeout containment: skip the timed-out rule rather than crashing the host.
        }
    }

    private static bool HasContextKeyword(
        string input,
        int matchStart,
        int matchLength,
        int windowChars,
        IReadOnlyList<string> keywords)
    {
        int windowStart = Math.Max(0, matchStart - windowChars);
        int windowEnd = Math.Min(input.Length, matchStart + matchLength + windowChars);
        ReadOnlySpan<char> slice = input.AsSpan(windowStart, windowEnd - windowStart);

        for (int i = 0; i < keywords.Count; i++)
        {
            if (slice.IndexOf(keywords[i].AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }
}