namespace Instancium.Scrubber.Detectors;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;
using Instancium.Scrubber.Checksums;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Built-in country-agnostic detector for universal PII primitives:
/// email addresses, IPv4/IPv6 addresses, Luhn-validated payment cards, and Mod-97-validated IBANs.
/// </summary>
public sealed partial class UniversalPiiDetector : IScrubberDetector
{
    private readonly LuhnChecksumValidator _luhn = new();
    private readonly Mod97ChecksumValidator _mod97 = new();

    /// <inheritdoc />
    public string DetectorId => "builtin:pii";

    /// <inheritdoc />
    public int Priority => 60;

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

        ScanEmails(input, candidates, cancellationToken);
        ScanIpv4(input, candidates, cancellationToken);
        ScanIpv6(input, candidates, cancellationToken);
        ScanPaymentCards(input, candidates, cancellationToken);
        ScanIbans(input, candidates, cancellationToken);
    }

    private static void ScanEmails(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in EmailRegex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                candidates.Add(new DetectionCandidate(
                    RuleId: "builtin:email",
                    TagPrefix: "EMAIL",
                    StartIndex: match.Index,
                    Length: match.Length,
                    Source: DetectionSource.BuiltIn,
                    Priority: 65));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void ScanIpv4(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in Ipv4Regex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (IPAddress.TryParse(match.ValueSpan, out IPAddress? ip)
                    && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    candidates.Add(new DetectionCandidate(
                        RuleId: "builtin:ipv4",
                        TagPrefix: "IP_ADDRESS",
                        StartIndex: match.Index,
                        Length: match.Length,
                        Source: DetectionSource.BuiltIn,
                        Priority: 55));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void ScanIpv6(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in Ipv6Regex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                ReadOnlySpan<char> value = match.ValueSpan;
                if (CountChar(value, ':') < 2)
                {
                    continue;
                }

                if (IPAddress.TryParse(value, out IPAddress? ip)
                    && ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    candidates.Add(new DetectionCandidate(
                        RuleId: "builtin:ipv6",
                        TagPrefix: "IP_ADDRESS",
                        StartIndex: match.Index,
                        Length: match.Length,
                        Source: DetectionSource.BuiltIn,
                        Priority: 55));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private void ScanPaymentCards(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in CardRegex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                int digitCount = CountDigits(match.ValueSpan);
                if (digitCount is < 13 or > 19)
                {
                    continue;
                }

                if (_luhn.IsValid(match.Value))
                {
                    candidates.Add(new DetectionCandidate(
                        RuleId: "builtin:payment-card",
                        TagPrefix: "CARD",
                        StartIndex: match.Index,
                        Length: match.Length,
                        Source: DetectionSource.BuiltIn,
                        Priority: 70));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private void ScanIbans(
        string input,
        ICollection<DetectionCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (Match match in IbanRegex().Matches(input))
            {
                cancellationToken.ThrowIfCancellationRequested();
                int compactLength = CountAlphanumeric(match.ValueSpan);
                if (compactLength is < 15 or > 34)
                {
                    continue;
                }

                if (_mod97.IsValid(match.Value))
                {
                    candidates.Add(new DetectionCandidate(
                        RuleId: "builtin:iban",
                        TagPrefix: "IBAN",
                        StartIndex: match.Index,
                        Length: match.Length,
                        Source: DetectionSource.BuiltIn,
                        Priority: 70));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static int CountChar(ReadOnlySpan<char> span, char target)
    {
        int count = 0;
        for (int i = 0; i < span.Length; i++)
        {
            if (span[i] == target)
            {
                count++;
            }
        }

        return count;
    }

    private static int CountDigits(ReadOnlySpan<char> span)
    {
        int count = 0;
        for (int i = 0; i < span.Length; i++)
        {
            if (span[i] is >= '0' and <= '9')
            {
                count++;
            }
        }

        return count;
    }

    private static int CountAlphanumeric(ReadOnlySpan<char> span)
    {
        int count = 0;
        for (int i = 0; i < span.Length; i++)
        {
            if (char.IsAsciiLetterOrDigit(span[i]))
            {
                count++;
            }
        }

        return count;
    }

    [GeneratedRegex(
        @"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(
        @"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(
        @"\b[0-9A-Fa-f:]{4,39}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex Ipv6Regex();

    [GeneratedRegex(
        @"\b(?:\d[ -]?){12,18}\d\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex CardRegex();

    [GeneratedRegex(
        @"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{2,4}){2,8}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex IbanRegex();
}