namespace Instancium.Scrubber.Detectors;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Built-in country-agnostic detector for universal credentials and secrets:
/// PEM private key blocks, JWTs, well-known API key prefixes, HTTP Authorization headers,
/// URI/connection-string credentials, and structured <c>.env</c>/JSON/YAML secret assignments.
/// </summary>
public sealed partial class UniversalSecretDetector : IScrubberDetector
{
    private const string PemBeginPrefix = "-----BEGIN ";
    private const string PemPrivateKeyMarker = "PRIVATE KEY-----";
    private const string PemEndPrefix = "-----END ";

    private static readonly HashSet<string> IgnoredPlaceholderValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "true",
        "false",
        "null",
        "none",
        "empty",
        "changeme",
        "replace_me",
        "your_api_key",
        "your_secret",
        "example",
        "redacted"
    };

    /// <inheritdoc />
    public string DetectorId => "builtin:secrets";

    /// <inheritdoc />
    public int Priority => 80;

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

        DetectPemPrivateKeys(input, candidates, cancellationToken);
        ScanRegex(JwtRegex(), input, "builtin:jwt", "JWT", priority: 90, groupIndex: 0, candidates, cancellationToken);
        ScanRegex(ApiKeyRegex(), input, "builtin:api-key", "API_KEY", priority: 88, groupIndex: 0, candidates, cancellationToken);
        ScanRegex(AuthHeaderRegex(), input, "builtin:auth-header", "AUTH_TOKEN", priority: 84, groupIndex: 1, candidates, cancellationToken);
        ScanRegex(UriCredentialRegex(), input, "builtin:uri-credential", "SECRET", priority: 84, groupIndex: 1, candidates, cancellationToken);
        ScanConnectionSecrets(input, candidates, cancellationToken);
        ScanStructuredKeyValues(input, candidates, cancellationToken);
    }

    private static void DetectPemPrivateKeys(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        int cursor = 0;
        while (cursor < input.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int beginIndex = input.IndexOf(PemBeginPrefix, cursor, StringComparison.Ordinal);
            if (beginIndex < 0)
            {
                break;
            }

            int lineEnd = input.IndexOf('\n', beginIndex);
            int headerEnd = lineEnd >= 0 ? lineEnd : input.Length;
            ReadOnlySpan<char> header = input.AsSpan(beginIndex, headerEnd - beginIndex);

            if (header.IndexOf(PemPrivateKeyMarker.AsSpan(), StringComparison.Ordinal) < 0)
            {
                cursor = beginIndex + PemBeginPrefix.Length;
                continue;
            }

            int endMarkerStart = input.IndexOf(PemEndPrefix, headerEnd, StringComparison.Ordinal);
            if (endMarkerStart < 0)
            {
                break;
            }

            int endKeyMarker = input.IndexOf(PemPrivateKeyMarker, endMarkerStart, StringComparison.Ordinal);
            if (endKeyMarker < 0)
            {
                cursor = endMarkerStart + PemEndPrefix.Length;
                continue;
            }

            int blockEnd = endKeyMarker + PemPrivateKeyMarker.Length;
            candidates.Add(new DetectionCandidate(
                RuleId: "builtin:pem-private-key",
                TagPrefix: "PRIVATE_KEY",
                StartIndex: beginIndex,
                Length: blockEnd - beginIndex,
                Source: DetectionSource.BuiltIn,
                Priority: 95));

            cursor = blockEnd;
        }
    }

    private static void ScanConnectionSecrets(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in ConnectionSecretRegex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Group valueGroup = match.Groups[1];
                if (!valueGroup.Success || valueGroup.Length == 0)
                {
                    continue;
                }

                (int start, int length) = TrimWrappingQuotes(input, valueGroup.Index, valueGroup.Length);
                if (length < 4 || IsIgnoredValue(input.AsSpan(start, length)))
                {
                    continue;
                }

                candidates.Add(new DetectionCandidate(
                    RuleId: "builtin:connection-secret",
                    TagPrefix: "SECRET",
                    StartIndex: start,
                    Length: length,
                    Source: DetectionSource.BuiltIn,
                    Priority: 82));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void ScanStructuredKeyValues(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in KeyValueSecretRegex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Group valueGroup = match.Groups[1].Success
                    ? match.Groups[1]
                    : match.Groups[2].Success
                        ? match.Groups[2]
                        : match.Groups[3];

                if (!valueGroup.Success || valueGroup.Length < 4)
                {
                    continue;
                }

                ReadOnlySpan<char> slice = input.AsSpan(valueGroup.Index, valueGroup.Length);
                if (IsIgnoredValue(slice))
                {
                    continue;
                }

                candidates.Add(new DetectionCandidate(
                    RuleId: "builtin:structured-secret",
                    TagPrefix: "SECRET",
                    StartIndex: valueGroup.Index,
                    Length: valueGroup.Length,
                    Source: DetectionSource.BuiltIn,
                    Priority: 74));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void ScanRegex(
        Regex regex,
        string input,
        string ruleId,
        string tagPrefix,
        int priority,
        int groupIndex,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in regex.Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Group target = groupIndex == 0 ? match : match.Groups[groupIndex];
                if (!target.Success || target.Length == 0)
                {
                    continue;
                }

                candidates.Add(new DetectionCandidate(
                    RuleId: ruleId,
                    TagPrefix: tagPrefix,
                    StartIndex: target.Index,
                    Length: target.Length,
                    Source: DetectionSource.BuiltIn,
                    Priority: priority));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static (int Start, int Length) TrimWrappingQuotes(string input, int start, int length)
    {
        if (length >= 2)
        {
            char first = input[start];
            char last = input[start + length - 1];
            if ((first == '"' && last == '"') || (first == '\'' && last == '\''))
            {
                return (start + 1, length - 2);
            }
        }

        return (start, length);
    }

    private static bool IsIgnoredValue(ReadOnlySpan<char> value)
    {
        ReadOnlySpan<char> trimmed = value.Trim();
        if (trimmed.Length < 4)
        {
            return true;
        }

        if (trimmed[0] == '[' && trimmed[^1] == ']')
        {
            return true;
        }

        if (trimmed[0] == '$' || (trimmed[0] == '{' && trimmed[^1] == '}'))
        {
            return true;
        }

        return IgnoredPlaceholderValues.Contains(trimmed.ToString());
    }

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(
        @"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex ApiKeyRegex();

    [GeneratedRegex(
        @"\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{16,})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex(
        @"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,64}:([^/\s@]{3,128})@",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex UriCredentialRegex();

    [GeneratedRegex(
        @"\b(?:Password|Pwd|AccountKey|SharedAccessKey|AccessKey|ClientSecret|ApiKey)[ \t]*=[ \t]*([^;\r\n""'\s]{4,}|""[^""\r\n]{4,}""|'[^'\r\n]{4,}')",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex ConnectionSecretRegex();

    [GeneratedRegex(
        @"(?:""|')?[A-Za-z0-9_.-]*(?:secret|password|passwd|pwd|api_?key|access_?key|private_?key|auth_?token|access_?token|refresh_?token|client_?secret|signing_?key|encryption_?key|bearer_?token)[A-Za-z0-9_.-]*(?:""|')?[ \t]*[:=][ \t]*(?:""([^""\r\n]{4,})""|'([^'\r\n]{4,})'|([^\s,#;""']{6,}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex KeyValueSecretRegex();
}