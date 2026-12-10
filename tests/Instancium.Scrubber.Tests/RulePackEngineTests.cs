namespace Instancium.Scrubber.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Engine;
using Instancium.Scrubber.Models;
using Instancium.Scrubber.RulePacks;
using Xunit;

public sealed class RulePackEngineTests
{
    private const string SampleWeightedPackJson = """
        {
          "packId": "custom-legal-example",
          "version": "1.0.0",
          "rules": [
            {
              "id": "custom-weighted-id",
              "tagPrefix": "TAX_ID",
              "pattern": "\\b\\d{10}\\b",
              "contextKeywords": ["TIN", "Tax ID", "VAT"],
              "windowChars": 48,
              "checksum": {
                "algorithm": "weighted_mod",
                "weights": [2, 4, 10, 3, 5, 9, 4, 6, 8],
                "modulo": 11,
                "secondaryModulo": 10,
                "checkDigitIndex": 9
              }
            },
            {
              "id": "internal-contract-ref",
              "tagPrefix": "CONTRACT",
              "pattern": "\\b[A-Z]{2}\\d{3}/\\d{2}/\\d+\\b"
            }
          ],
          "literals": [
            { "value": "Project Codename", "tagPrefix": "PROJECT", "caseSensitive": false }
          ]
        }
        """;

    [Fact]
    public void RulePack_ValidatesWeightedModContextKeywordsAndLiterals()
    {
        var loader = new RulePackLoader();
        RulePackLoadResult loaded = loader.LoadFromJson(SampleWeightedPackJson, RulePackPrecedence.Config);

        Assert.True(loaded.IsSuccess);
        Assert.NotNull(loaded.Pack);

        var engine = new ScrubberEngine(rulePacks: [loaded.Pack!]);
        string input = """
            Vendor TIN: 7707083893 signed agreement AB123/26/9001 for project codename.
            Invalid TIN checksum: 7707083894 should stay untouched.
            No keyword nearby: 7707083893 should also stay untouched when outside context window.
            """;

        ScrubResult result = engine.Scrub(input, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Contains("Vendor TIN: [TAX_ID_1]", result.SanitizedText);
        Assert.Contains("[CONTRACT_1]", result.SanitizedText);
        Assert.Contains("[PROJECT_1]", result.SanitizedText);
        Assert.Contains("7707083894", result.SanitizedText);
        Assert.Contains("No keyword nearby: 7707083893", result.SanitizedText);
    }

    [Fact]
    public void RulePackLoader_RejectsUnsupportedBacktrackingPatternDeterministically()
    {
        const string badRegexPack = """
            {
              "packId": "adversarial-pack",
              "version": "1.0.0",
              "rules": [
                {
                  "id": "backreference-rule",
                  "tagPrefix": "BAD",
                  "pattern": "(\\w+)\\1"
                }
              ]
            }
            """;

        var loader = new RulePackLoader();
        RulePackLoadResult loaded = loader.LoadFromJson(badRegexPack, RulePackPrecedence.Config);

        Assert.False(loaded.IsSuccess);
        Assert.Null(loaded.Pack);
        Assert.Contains(loaded.Diagnostics, d =>
            d.Severity == RulePackDiagnosticSeverity.Error
            && string.Equals(d.RuleId, "backreference-rule", StringComparison.Ordinal));
    }

    [Fact]
    public void RulePack_HandlesAdversarialReDoSInputInLinearTime()
    {
        const string redosPatternPack = """
            {
              "packId": "redos-test",
              "version": "1.0.0",
              "rules": [
                {
                  "id": "nested-quantifier",
                  "tagPrefix": "TOKEN",
                  "pattern": "(a+)+b"
                }
              ]
            }
            """;

        var loader = new RulePackLoader();
        RulePackLoadResult loaded = loader.LoadFromJson(redosPatternPack, RulePackPrecedence.Config);

        Assert.True(loaded.IsSuccess);
        var engine = new ScrubberEngine(
            new ScrubberOptions
            {
                EnableBuiltInSecrets = false,
                EnableBuiltInPii = false,
                EnableEntropyDetector = false
            },
            rulePacks: [loaded.Pack!]);

        string evilInput = new string('a', 50_000) + "!";
        var stopwatch = Stopwatch.StartNew();
        ScrubResult result = engine.Scrub(evilInput, cancellationToken: TestContext.Current.CancellationToken);
        stopwatch.Stop();

        Assert.Equal(evilInput, result.SanitizedText);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1), $"Scrub took {stopwatch.Elapsed}.");
    }

    [Fact]
    public void RulePack_PolicyPrecedenceCannotBeOverriddenByConfig()
    {
        const string configPackJson = """
            {
              "packId": "shared-corp-pack",
              "version": "1.0.0",
              "literals": [
                { "value": "AlphaSecret", "tagPrefix": "CONFIG_TAG" }
              ]
            }
            """;

        const string policyPackJson = """
            {
              "packId": "shared-corp-pack",
              "version": "2.0.0",
              "literals": [
                { "value": "AlphaSecret", "tagPrefix": "POLICY_TAG" }
              ]
            }
            """;

        var loader = new RulePackLoader();
        CompiledRulePack configPack = loader.LoadFromJson(configPackJson, RulePackPrecedence.Config).Pack!;
        CompiledRulePack policyPack = loader.LoadFromJson(policyPackJson, RulePackPrecedence.Policy).Pack!;

        var engine = new ScrubberEngine(rulePacks: [policyPack, configPack]);
        ScrubResult result = engine.Scrub(
            "Payload mentions AlphaSecret here.",
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Contains("[POLICY_TAG_1]", result.SanitizedText);
        Assert.DoesNotContain("CONFIG_TAG", result.SanitizedText);
    }

    [Fact]
    public void ScrubberEngine_SupportsCustomCSharpDetectorExtension()
    {
        var engine = new ScrubberEngine(
            new ScrubberOptions
            {
                EnableBuiltInSecrets = false,
                EnableBuiltInPii = false,
                EnableEntropyDetector = false
            },
            customDetectors: [new DealCodeDetector()]);

        ScrubResult result = engine.Scrub(
            "Approved under DEAL-9942 for Q4.",
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal("Approved under [DEAL_1] for Q4.", result.SanitizedText);
        Assert.Single(result.Spans);
        Assert.Equal(DetectionSource.CustomDetector, result.Spans[0].Source);
    }

    private sealed class DealCodeDetector : IScrubberDetector
    {
        public string DetectorId => "custom:deal-code";
        public int Priority => 150;

        public void Detect(
            string input,
            ICollection<DetectionCandidate> candidates,
            CancellationToken cancellationToken = default)
        {
            const string target = "DEAL-9942";
            int index = input.IndexOf(target, StringComparison.Ordinal);
            if (index >= 0)
            {
                candidates.Add(new DetectionCandidate(
                    DetectorId,
                    "DEAL",
                    index,
                    target.Length,
                    DetectionSource.CustomDetector,
                    Priority));
            }
        }
    }
}