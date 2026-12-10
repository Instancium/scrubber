namespace Instancium.Scrubber.Tests;

using System;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Engine;
using Instancium.Scrubber.Models;
using Xunit;

public sealed class ScrubSessionRehydrateTests
{
    [Fact]
    public void ScrubAndRehydrate_RestoresOriginalValuesAndReusesDeterministicPlaceholders()
    {
        var engine = new ScrubberEngine();
        using IScrubSession session = engine.CreateSession();

        session.AddLiterals(
        [
            new SessionLiteral("Contoso Holdings Ltd.", "ORG", CaseSensitive: false),
            new SessionLiteral("Elena Vance", "PERSON", CaseSensitive: false)
        ]);

        string source = """
            Director Elena Vance at Contoso Holdings Ltd. can be reached at elena@contoso.example.
            Please copy Elena Vance and elena@contoso.example on the final memo.
            """;

        ScrubResult scrubbed = engine.Scrub(source, session, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("Elena Vance", scrubbed.SanitizedText);
        Assert.DoesNotContain("Contoso Holdings Ltd.", scrubbed.SanitizedText);
        Assert.DoesNotContain("elena@contoso.example", scrubbed.SanitizedText);
        Assert.Equal(3, session.MappingCount);

        string frontierResponse =
            "Summary: [PERSON_1] represents [ORG_1]; send the signed copy to [EMAIL_1].";

        RehydrateResult rehydrated = session.Rehydrate(frontierResponse);

        Assert.False(rehydrated.HasIssues);
        Assert.Equal(3, rehydrated.RestoredCount);
        Assert.Equal(
            "Summary: Elena Vance represents Contoso Holdings Ltd.; send the signed copy to elena@contoso.example.",
            rehydrated.RestoredText);
    }

    [Fact]
    public void Rehydrate_ReportsUnknownAndMissingPlaceholdersDeterministically()
    {
        var engine = new ScrubberEngine();
        using IScrubSession session = engine.CreateSession();

        engine.Scrub(
            "Notify alice@example.org and bob@example.org.",
            session,
            TestContext.Current.CancellationToken);

        string mutatedResponse = "Confirmed for [EMAIL_1] and hallucinated [EMAIL_99].";
        RehydrateResult rehydrated = session.Rehydrate(mutatedResponse);

        Assert.True(rehydrated.HasIssues);
        Assert.Equal(1, rehydrated.RestoredCount);
        Assert.Contains("alice@example.org", rehydrated.RestoredText);
        Assert.Contains("[EMAIL_99]", rehydrated.RestoredText);
        Assert.Contains(rehydrated.Diagnostics, d =>
            d.Kind == RehydrateIssueKind.UnknownPlaceholder && d.Placeholder == "[EMAIL_99]");
        Assert.Contains(rehydrated.Diagnostics, d =>
            d.Kind == RehydrateIssueKind.MissingExpectedPlaceholder && d.Placeholder == "[EMAIL_2]");
    }

    [Fact]
    public void Session_ClearAndDisposePurgeRamMappings()
    {
        var engine = new ScrubberEngine();
        IScrubSession session = engine.CreateSession();

        engine.Scrub("Contact ops@example.net", session, TestContext.Current.CancellationToken);
        Assert.Equal(1, session.MappingCount);

        session.Clear();
        Assert.Equal(0, session.MappingCount);
        Assert.False(session.TryGetOriginalValue("[EMAIL_1]", out _));

        session.Dispose();
        Assert.Throws<ObjectDisposedException>(() => session.GetMappingsSnapshot());
    }
}