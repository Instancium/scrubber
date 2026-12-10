namespace Instancium.Scrubber.Configuration;

using System;

/// <summary>
/// Configurable operational parameters governing <c>Instancium.Scrubber</c> execution,
/// anti-ReDoS ceilings, placeholder formatting, and built-in detector toggles.
/// WHY OPTIONS: externalizes all thresholds and timeouts so callers and enterprise policies
/// can tune behavior without modifying core library code.
/// </summary>
public sealed class ScrubberOptions
{
    /// <summary>
    /// Gets or sets the hard per-rule regular expression match timeout in milliseconds.
    /// Defaults to <c>100</c> ms to prevent catastrophic latency spikes on adversarial input.
    /// </summary>
    public int RegexTimeoutMs { get; set; } = 100;

    /// <summary>
    /// Gets or sets the opening delimiter wrapped around minted placeholders (default <c>[</c>).
    /// </summary>
    public string PlaceholderOpenDelimiter { get; set; } = "[";

    /// <summary>
    /// Gets or sets the closing delimiter wrapped around minted placeholders (default <c>]</c>).
    /// </summary>
    public string PlaceholderCloseDelimiter { get; set; } = "]";

    /// <summary>
    /// Gets or sets a value indicating whether universal secret detectors (tokens, keys,
    /// PEM blocks, connection strings, and <c>.env</c>/JSON/YAML secrets) are enabled.
    /// </summary>
    public bool EnableBuiltInSecrets { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether universal PII detectors (emails, IP addresses,
    /// Luhn payment cards, and Mod-97 IBANs) are enabled.
    /// </summary>
    public bool EnableBuiltInPii { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether Shannon entropy scanning for unlabelled secrets is enabled.
    /// </summary>
    public bool EnableEntropyDetector { get; set; } = true;

    /// <summary>
    /// Gets or sets the minimum Shannon entropy (bits per character) required to flag an unlabelled token.
    /// </summary>
    public double EntropyThreshold { get; set; } = 4.2;

    /// <summary>
    /// Gets or sets the minimum character length of a token evaluated by the Shannon entropy detector.
    /// </summary>
    public int EntropyMinTokenLength { get; set; } = 20;

    /// <summary>
    /// Gets or sets the maximum accepted input length in UTF-16 characters to bound memory usage.
    /// </summary>
    public int MaxInputLength { get; set; } = 2_000_000;

    /// <summary>
    /// Gets the validated <see cref="TimeSpan"/> representation of <see cref="RegexTimeoutMs"/>.
    /// </summary>
    public TimeSpan RegexTimeout => TimeSpan.FromMilliseconds(RegexTimeoutMs);

    /// <summary>
    /// Validates all operational bounds so misconfigurations fail fast at construction time.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown when any setting is outside safe bounds.</exception>
    public void Validate()
    {
        if (RegexTimeoutMs < 10 || RegexTimeoutMs > 5_000)
        {
            throw new InvalidOperationException(
                "ScrubberOptions.RegexTimeoutMs must be between 10 and 5000.");
        }

        if (string.IsNullOrWhiteSpace(PlaceholderOpenDelimiter)
            || string.IsNullOrWhiteSpace(PlaceholderCloseDelimiter))
        {
            throw new InvalidOperationException(
                "Placeholder delimiters must not be empty or whitespace.");
        }

        if (EntropyThreshold is < 2.0 or > 8.0)
        {
            throw new InvalidOperationException(
                "ScrubberOptions.EntropyThreshold must be between 2.0 and 8.0.");
        }

        if (EntropyMinTokenLength < 8 || EntropyMinTokenLength > 256)
        {
            throw new InvalidOperationException(
                "ScrubberOptions.EntropyMinTokenLength must be between 8 and 256.");
        }

        if (MaxInputLength < 1_024 || MaxInputLength > 50_000_000)
        {
            throw new InvalidOperationException(
                "ScrubberOptions.MaxInputLength must be between 1024 and 50000000.");
        }
    }
}