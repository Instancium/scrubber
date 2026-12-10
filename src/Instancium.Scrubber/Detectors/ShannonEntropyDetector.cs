namespace Instancium.Scrubber.Detectors;

using System;
using System.Collections.Generic;
using System.Threading;
using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Linear-time Shannon entropy detector catching unlabelled high-entropy secrets (such as custom
/// API keys, cryptographic tokens, or random passwords) that do not match a known prefix.
/// WHY LOW PRIORITY: acts as a safety net behind specific built-in and Rule Pack detectors so
/// concrete classifications (<c>JWT</c>, <c>API_KEY</c>) always win on overlap.
/// </summary>
public sealed class ShannonEntropyDetector : IScrubberDetector
{
    private const int MaxTokenLength = 256;

    private readonly double _threshold;
    private readonly int _minTokenLength;

    /// <summary>
    /// Initializes a new instance of the <see cref="ShannonEntropyDetector"/> class.
    /// </summary>
    /// <param name="options">Validated scrubber options supplying entropy threshold and minimum length.</param>
    public ShannonEntropyDetector(ScrubberOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _threshold = options.EntropyThreshold;
        _minTokenLength = options.EntropyMinTokenLength;
    }

    /// <inheritdoc />
    public string DetectorId => "builtin:entropy";

    /// <inheritdoc />
    public int Priority => 20;

    /// <inheritdoc />
    public void Detect(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(candidates);

        int length = input.Length;
        int index = 0;

        while (index < length)
        {
            cancellationToken.ThrowIfCancellationRequested();

            while (index < length && !IsBaseTokenChar(input[index]))
            {
                index++;
            }

            int start = index;
            while (index < length && IsBaseTokenChar(input[index]))
            {
                index++;
            }

            // Include up to two trailing '=' characters only when they terminate the token (Base64 padding),
            // never when '=' acts as a KEY=VALUE assignment separator.
            int padEnd = index;
            while (padEnd < length && padEnd - index < 2 && input[padEnd] == '=')
            {
                padEnd++;
            }

            if (padEnd > index && (padEnd == length || (!IsBaseTokenChar(input[padEnd]) && input[padEnd] != '=')))
            {
                index = padEnd;
            }

            int tokenLength = index - start;
            if (tokenLength < _minTokenLength || tokenLength > MaxTokenLength)
            {
                continue;
            }

            ReadOnlySpan<char> token = input.AsSpan(start, tokenLength);
            if (!IsEligibleSecretToken(token))
            {
                continue;
            }

            double entropy = ComputeShannonEntropy(token);
            if (entropy >= _threshold)
            {
                candidates.Add(new DetectionCandidate(
                    RuleId: DetectorId,
                    TagPrefix: "HIGH_ENTROPY",
                    StartIndex: start,
                    Length: tokenLength,
                    Source: DetectionSource.BuiltIn,
                    Priority: Priority));
            }
        }
    }

    /// <summary>
    /// Computes Shannon entropy in bits per character over ASCII characters of <paramref name="token"/>.
    /// </summary>
    /// <param name="token">The candidate token slice.</param>
    /// <returns>Entropy in bits per character.</returns>
    public static double ComputeShannonEntropy(ReadOnlySpan<char> token)
    {
        if (token.Length == 0)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[128];
        int asciiCount = 0;

        for (int i = 0; i < token.Length; i++)
        {
            char ch = token[i];
            if (ch < 128)
            {
                counts[ch]++;
                asciiCount++;
            }
        }

        if (asciiCount == 0)
        {
            return 0.0;
        }

        double entropy = 0.0;
        double total = asciiCount;

        for (int i = 0; i < counts.Length; i++)
        {
            int count = counts[i];
            if (count == 0)
            {
                continue;
            }

            double probability = count / total;
            entropy -= probability * Math.Log2(probability);
        }

        return entropy;
    }

    private static bool IsBaseTokenChar(char ch) =>
        ch is >= 'A' and <= 'Z'
            or >= 'a' and <= 'z'
            or >= '0' and <= '9'
            or '_' or '-' or '+' or '/';

    private static bool IsEligibleSecretToken(ReadOnlySpan<char> token)
    {
        // Reject tokens that look like filesystem paths with multiple slashes.
        int slashCount = 0;
        bool hasLower = false;
        bool hasUpper = false;
        bool hasDigit = false;
        bool hasSymbol = false;

        for (int i = 0; i < token.Length; i++)
        {
            char ch = token[i];
            if (ch == '/')
            {
                slashCount++;
                if (slashCount > 2)
                {
                    return false;
                }
            }

            if (ch is >= 'a' and <= 'z')
            {
                hasLower = true;
            }
            else if (ch is >= 'A' and <= 'Z')
            {
                hasUpper = true;
            }
            else if (ch is >= '0' and <= '9')
            {
                hasDigit = true;
            }
            else
            {
                hasSymbol = true;
            }
        }

        // Standard GUIDs (36 chars with 4 hyphens) are usually correlation IDs, not secrets.
        if (token.Length == 36 && Guid.TryParse(token, out _))
        {
            return false;
        }

        int classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        if (classes >= 3)
        {
            return true;
        }

        // Allow long hex-like or alphanumeric keys (e.g., 32+ char tokens with digits + letters).
        return token.Length >= 32 && hasDigit && (hasLower || hasUpper);
    }
}