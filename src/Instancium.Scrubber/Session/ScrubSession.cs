namespace Instancium.Scrubber.Session;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.RegularExpressions;
using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Thread-safe, strictly RAM-only implementation of <see cref="IScrubSession"/>.
/// Guarantees deterministic placeholder numbering within a session and flags missing or
/// mutated placeholders during <see cref="Rehydrate"/> without ever persisting secrets.
/// </summary>
public sealed class ScrubSession : IScrubSession
{
    private readonly object _syncLock = new();
    private readonly string _openDelimiter;
    private readonly string _closeDelimiter;
    private readonly Regex _placeholderScanner;
    private readonly Dictionary<(string Prefix, string Original), string> _originalToPlaceholder = new();
    private readonly Dictionary<string, string> _placeholderToOriginal = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _prefixCounters = new(StringComparer.Ordinal);
    private readonly List<SessionLiteral> _literals = new();
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="ScrubSession"/> class.
    /// </summary>
    /// <param name="options">Optional validated scrubber options supplying delimiters and regex timeout.</param>
    public ScrubSession(ScrubberOptions? options = null)
    {
        ScrubberOptions effective = options ?? new ScrubberOptions();
        effective.Validate();

        _openDelimiter = effective.PlaceholderOpenDelimiter;
        _closeDelimiter = effective.PlaceholderCloseDelimiter;

        string pattern = Regex.Escape(_openDelimiter)
            + @"[A-Z][A-Z0-9_]*_\d+"
            + Regex.Escape(_closeDelimiter);

        _placeholderScanner = new Regex(
            pattern,
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
            effective.RegexTimeout);
    }

    /// <inheritdoc />
    public int MappingCount
    {
        get
        {
            lock (_syncLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _placeholderToOriginal.Count;
            }
        }
    }

    /// <inheritdoc />
    public string GetOrAddPlaceholder(string tagPrefix, string originalValue)
    {
        ArgumentException.ThrowIfNullOrEmpty(originalValue);
        string normalizedPrefix = NormalizeTagPrefix(tagPrefix);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var key = (normalizedPrefix, originalValue);
            if (_originalToPlaceholder.TryGetValue(key, out string? existing))
            {
                return existing;
            }

            int nextIndex = _prefixCounters.TryGetValue(normalizedPrefix, out int current)
                ? current + 1
                : 1;
            _prefixCounters[normalizedPrefix] = nextIndex;

            string placeholder = $"{_openDelimiter}{normalizedPrefix}_{nextIndex}{_closeDelimiter}";
            _originalToPlaceholder[key] = placeholder;
            _placeholderToOriginal[placeholder] = originalValue;
            return placeholder;
        }
    }

    /// <inheritdoc />
    public bool TryGetOriginalValue(string placeholder, [NotNullWhen(true)] out string? originalValue)
    {
        if (string.IsNullOrEmpty(placeholder))
        {
            originalValue = null;
            return false;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _placeholderToOriginal.TryGetValue(placeholder, out originalValue);
        }
    }

    /// <inheritdoc />
    public IReadOnlyDictionary<string, string> GetMappingsSnapshot()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new Dictionary<string, string>(_placeholderToOriginal, StringComparer.Ordinal);
        }
    }

    /// <inheritdoc />
    public void AddLiteral(string value, string tagPrefix, bool caseSensitive = false)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        string trimmedValue = value.Trim();
        string normalizedPrefix = NormalizeTagPrefix(tagPrefix);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            for (int i = 0; i < _literals.Count; i++)
            {
                SessionLiteral existing = _literals[i];
                StringComparison comparison = existing.CaseSensitive || caseSensitive
                    ? StringComparison.Ordinal
                    : StringComparison.OrdinalIgnoreCase;

                if (string.Equals(existing.Value, trimmedValue, comparison))
                {
                    return;
                }
            }

            _literals.Add(new SessionLiteral(trimmedValue, normalizedPrefix, caseSensitive));
        }
    }

    /// <inheritdoc />
    public void AddLiterals(IEnumerable<SessionLiteral> literals)
    {
        ArgumentNullException.ThrowIfNull(literals);

        foreach (SessionLiteral literal in literals)
        {
            if (literal is not null)
            {
                AddLiteral(literal.Value, literal.TagPrefix, literal.CaseSensitive);
            }
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<SessionLiteral> GetLiteralsSnapshot()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _literals.ToArray();
        }
    }

    /// <inheritdoc />
    public RehydrateResult Rehydrate(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        Dictionary<string, string> snapshot;
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            snapshot = new Dictionary<string, string>(_placeholderToOriginal, StringComparer.Ordinal);
        }

        var diagnostics = new List<RehydrateDiagnostic>();
        var seenKnown = new HashSet<string>(StringComparer.Ordinal);
        var seenUnknown = new HashSet<string>(StringComparer.Ordinal);
        int restoredCount = 0;

        string restoredText = text.Length == 0
            ? string.Empty
            : ReplacePlaceholders(text, snapshot, seenKnown, seenUnknown, diagnostics, ref restoredCount);

        foreach (string expectedPlaceholder in snapshot.Keys)
        {
            if (!seenKnown.Contains(expectedPlaceholder))
            {
                diagnostics.Add(new RehydrateDiagnostic(
                    expectedPlaceholder,
                    RehydrateIssueKind.MissingExpectedPlaceholder,
                    $"Expected session placeholder '{expectedPlaceholder}' was not present in the response."));
            }
        }

        return new RehydrateResult(restoredText, restoredCount, diagnostics);
    }

    /// <inheritdoc />
    public void Clear()
    {
        lock (_syncLock)
        {
            _originalToPlaceholder.Clear();
            _placeholderToOriginal.Clear();
            _prefixCounters.Clear();
            _literals.Clear();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_syncLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _originalToPlaceholder.Clear();
            _placeholderToOriginal.Clear();
            _prefixCounters.Clear();
            _literals.Clear();
        }
    }

    /// <summary>
    /// Normalizes a caller- or rule-supplied tag prefix into a strict uppercase token
    /// (<c>[A-Z][A-Z0-9_]*</c>) so rehydration scanning remains deterministic.
    /// </summary>
    internal static string NormalizeTagPrefix(string? tagPrefix)
    {
        if (string.IsNullOrWhiteSpace(tagPrefix))
        {
            return "SECRET";
        }

        var builder = new StringBuilder(tagPrefix.Length);
        foreach (char ch in tagPrefix.Trim())
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                builder.Append(char.ToUpperInvariant(ch));
            }
            else if (ch is '_' or '-' or ' ')
            {
                if (builder.Length > 0 && builder[^1] != '_')
                {
                    builder.Append('_');
                }
            }
        }

        string result = builder.ToString().Trim('_');
        if (result.Length == 0 || !char.IsAsciiLetter(result[0]))
        {
            return "SECRET";
        }

        return result;
    }

    private string ReplacePlaceholders(
        string text,
        Dictionary<string, string> snapshot,
        HashSet<string> seenKnown,
        HashSet<string> seenUnknown,
        List<RehydrateDiagnostic> diagnostics,
        ref int restoredCount)
    {
        var builder = new StringBuilder(text.Length);
        int cursor = 0;

        foreach (Match match in _placeholderScanner.Matches(text))
        {
            if (match.Index > cursor)
            {
                builder.Append(text, cursor, match.Index - cursor);
            }

            string token = match.Value;
            if (snapshot.TryGetValue(token, out string? original))
            {
                builder.Append(original);
                seenKnown.Add(token);
                restoredCount++;
            }
            else
            {
                builder.Append(token);
                if (seenUnknown.Add(token))
                {
                    diagnostics.Add(new RehydrateDiagnostic(
                        token,
                        RehydrateIssueKind.UnknownPlaceholder,
                        $"Unrecognized or mutated placeholder '{token}' was not found in the active session map."));
                }
            }

            cursor = match.Index + match.Length;
        }

        if (cursor < text.Length)
        {
            builder.Append(text, cursor, text.Length - cursor);
        }

        return builder.ToString();
    }
}