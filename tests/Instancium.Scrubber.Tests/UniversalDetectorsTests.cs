namespace Instancium.Scrubber.Tests;

using Instancium.Scrubber.Configuration;
using Instancium.Scrubber.Engine;
using Instancium.Scrubber.Models;
using Xunit;

public sealed class UniversalDetectorsTests
{
    [Fact]
    public void Scrub_RedactsUniversalSecretsAndStructuredConfigs()
    {
        var engine = new ScrubberEngine();
        string jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        string apiKey = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv";
        string pem = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n-----END PRIVATE KEY-----";
        string input = $"""
            Authorization: Bearer {jwt}
            OPENAI_KEY={apiKey}
            Server=10.0.0.5;Database=prod;Password=SuperSecretValue99!;
            API_SECRET="MyTopSecretToken12345"
            {pem}
            """;

        ScrubResult result = engine.Scrub(input, cancellationToken: TestContext.Current.CancellationToken);

        Assert.DoesNotContain(jwt, result.SanitizedText);
        Assert.DoesNotContain(apiKey, result.SanitizedText);
        Assert.DoesNotContain("SuperSecretValue99!", result.SanitizedText);
        Assert.DoesNotContain("MyTopSecretToken12345", result.SanitizedText);
        Assert.DoesNotContain("MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw", result.SanitizedText);
        Assert.Contains("[JWT_1]", result.SanitizedText);
        Assert.Contains("[API_KEY_1]", result.SanitizedText);
        Assert.Contains("[PRIVATE_KEY_1]", result.SanitizedText);
        Assert.True(result.Spans.Count >= 5);
    }

    [Fact]
    public void Scrub_RedactsUniversalPiiAndValidatesLuhnAndMod97()
    {
        var engine = new ScrubberEngine();
        string input = """
            Contact: security.lead@corp-example.com from 192.168.10.42
            Valid card: 4532-0151-1283-0366
            Invalid card: 4532-0151-1283-0367
            Valid IBAN: GB82 WEST 1234 5698 7654 32
            Invalid IBAN: GB82 WEST 1234 5698 7654 33
            """;

        ScrubResult result = engine.Scrub(input, cancellationToken: TestContext.Current.CancellationToken);

        Assert.DoesNotContain("security.lead@corp-example.com", result.SanitizedText);
        Assert.DoesNotContain("192.168.10.42", result.SanitizedText);
        Assert.DoesNotContain("4532-0151-1283-0366", result.SanitizedText);
        Assert.Contains("4532-0151-1283-0367", result.SanitizedText);
        Assert.DoesNotContain("GB82 WEST 1234 5698 7654 32", result.SanitizedText);
        Assert.Contains("GB82 WEST 1234 5698 7654 33", result.SanitizedText);
        Assert.Contains("[EMAIL_1]", result.SanitizedText);
        Assert.Contains("[IP_ADDRESS_1]", result.SanitizedText);
        Assert.Contains("[CARD_1]", result.SanitizedText);
        Assert.Contains("[IBAN_1]", result.SanitizedText);
    }

    [Fact]
    public void Scrub_EntropyDetectorFlagsUnlabelledHighEntropyTokenButIgnoresGuidAndProse()
    {
        var options = new ScrubberOptions
        {
            EnableBuiltInSecrets = false,
            EnableBuiltInPii = false,
            EnableEntropyDetector = true
        };
        var engine = new ScrubberEngine(options);
        string highEntropy = "x9K2mP7qR4vW8zB1cN5tY3hJ6fL0dS9a";
        string guid = "550e8400-e29b-41d4-a716-446655440000";
        string input = $"Request {guid} carried raw token {highEntropy} across sovereign local bridge.";

        ScrubResult result = engine.Scrub(input, cancellationToken: TestContext.Current.CancellationToken);

        Assert.DoesNotContain(highEntropy, result.SanitizedText);
        Assert.Contains("[HIGH_ENTROPY_1]", result.SanitizedText);
        Assert.Contains(guid, result.SanitizedText);
        Assert.Contains("sovereign local bridge", result.SanitizedText);
    }
}