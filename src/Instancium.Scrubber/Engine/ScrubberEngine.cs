namespace Instancium.Scrubber.Engine;

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using Instancium.Scrubber.Checksums;
using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Detectors;
using Instancium.Scrubber.Models;
using Instancium.Scrubber.RulePacks;
using Instancium.Scrubber.Session;

/// <summary>
/// Default thread-safe, zero-AI implementation of <see cref="IScrubberEngine"/> composing built-in
/// universal detectors, precedence-merged declarative JSON Rule Packs, custom C# detectors,
/// and strictly RAM-only tokenization sessions.
/// </summary>
public sealed class ScrubberEngine : IScrubberEngine
{
    private const int SessionLiteralPriority = 200;

    private readonly ScrubberOptions _options;
    private readonly IReadOnlyList<IScrubberDetector> _detectors;

    /// <summary>
    /// Initializes a new instance of the <see cref="ScrubberEngine"/> class.
    /// </summary>
    /// <param name="options">Optional validated operational options.</param>
    /// <param name="rulePacks">Optional compiled JSON Rule Packs (merged via <c>Default -&gt; Config -&gt; Policy</c>).</param>
    /// <param name="customDetectors">Optional custom C# <see cref="IScrubberDetector"/> extensions.</param>
    /// <param name="customChecksums">Optional custom C# <see cref="IChecksumValidator"/> extensions.</param>
    public ScrubberEngine(
        ScrubberOptions? options = null,
        IEnumerable<CompiledRulePack>? rulePacks = null,
        IEnumerable<IScrubberDetector>? customDetectors = null,
        IEnumerable<IChecksumValidator>? customChecksums = null)
    {
        _options = options ?? new ScrubberOptions();
        _options.Validate();

        var checksumRegistry = new ChecksumRegistry(customChecksums);
        var pipeline = new List<IScrubberDetector>();

        if (_options.EnableBuiltInSecrets)
        {
            pipeline.Add(new UniversalSecretDetector());
        }

        if (_options.EnableBuiltInPii)
        {
            pipeline.Add(new UniversalPiiDetector());
        }

        if (_options.EnableEntropyDetector)
        {
            pipeline.Add(new ShannonEntropyDetector(_options));
        }

        if (rulePacks is not null)
        {
            IReadOnlyList<CompiledRulePack> effectivePacks = RulePackLoader.MergeByPrecedence(rulePacks);
            for (int i = 0; i < effectivePacks.Count; i++)
            {
                pipeline.Add(new RulePackDetector(effectivePacks[i], checksumRegistry));
            }
        }

        if (customDetectors is not null)
        {
            foreach (IScrubberDetector detector in customDetectors)
            {
                ArgumentNullException.ThrowIfNull(detector);
                pipeline.Add(detector);
            }
        }

        _detectors = pipeline;
    }

    /// <summary>
    /// Gets the validated operational options active on this engine instance.
    /// </summary>
    public ScrubberOptions Options => _options;

    /// <summary>
    /// Gets the ordered list of active detectors registered in this engine.
    /// </summary>
    public IReadOnlyList<IScrubberDetector> Detectors => _detectors;

    /// <inheritdoc />
    public IScrubSession CreateSession() => new ScrubSession(_options);

    /// <inheritdoc />
    public ScrubResult Scrub(
        string input,
        IScrubSession? session = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        if (input.Length > _options.MaxInputLength)
        {
            throw new ArgumentException(
                $"Input length ({input.Length}) exceeds ScrubberOptions.MaxInputLength ({_options.MaxInputLength}).",
                nameof(input));
        }

        if (input.Length == 0)
        {
            return new ScrubResult(string.Empty, Array.Empty<RedactedSpan>());
        }

        bool ownsSession = session is null;
        IScrubSession activeSession = session ?? CreateSession();

        try
        {
            var candidates = new List<DetectionCandidate>();

            for (int i = 0; i < _detectors.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                _detectors[i].Detect(input, candidates, cancellationToken);
            }

            IReadOnlyList<SessionLiteral> sessionLiterals = activeSession.GetLiteralsSnapshot();
            if (sessionLiterals.Count > 0)
            {
                RulePackDetector.DetectLiterals(
                    input,
                    sessionLiterals,
                    ruleIdPrefix: "session:literal",
                    source: DetectionSource.SessionLiteral,
                    priority: SessionLiteralPriority,
                    candidates,
                    cancellationToken);
            }

            IReadOnlyList<DetectionCandidate> resolved = OverlapResolver.Resolve(candidates, input.Length);
            if (resolved.Count == 0)
            {
                return new ScrubResult(input, Array.Empty<RedactedSpan>());
            }

            var sanitized = new StringBuilder(input.Length);
            var spans = new List<RedactedSpan>(resolved.Count);
            int cursor = 0;

            for (int i = 0; i < resolved.Count; i++)
            {
                DetectionCandidate match = resolved[i];
                if (match.StartIndex > cursor)
                {
                    sanitized.Append(input, cursor, match.StartIndex - cursor);
                }

                string originalSlice = input.Substring(match.StartIndex, match.Length);
                string placeholder = activeSession.GetOrAddPlaceholder(match.TagPrefix, originalSlice);

                sanitized.Append(placeholder);
                spans.Add(new RedactedSpan(
                    match.RuleId,
                    match.TagPrefix,
                    placeholder,
                    match.StartIndex,
                    match.Length,
                    match.Source));

                cursor = match.StartIndex + match.Length;
            }

            if (cursor < input.Length)
            {
                sanitized.Append(input, cursor, input.Length - cursor);
            }

            return new ScrubResult(sanitized.ToString(), spans);
        }
        finally
        {
            if (ownsSession)
            {
                activeSession.Dispose();
            }
        }
    }
}