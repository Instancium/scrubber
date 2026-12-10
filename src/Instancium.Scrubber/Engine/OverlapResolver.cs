namespace Instancium.Scrubber.Engine;

using System.Collections.Generic;
using Instancium.Scrubber.Models;

/// <summary>
/// Resolves overlapping <see cref="DetectionCandidate"/> spans into a deterministic,
/// non-overlapping sequence ordered by ascending <see cref="DetectionCandidate.StartIndex"/>.
/// WHY LONGEST-THEN-PRIORITY: ensures full composite secrets (such as PEM blocks or complete
/// API keys) and higher-precedence Policy/Session rules always win over partial inner matches.
/// </summary>
internal static class OverlapResolver
{
    public static IReadOnlyList<DetectionCandidate> Resolve(
        IReadOnlyList<DetectionCandidate> candidates,
        int inputLength)
    {
        if (candidates.Count == 0 || inputLength <= 0)
        {
            return [];
        }

        var valid = new List<DetectionCandidate>(candidates.Count);
        for (int i = 0; i < candidates.Count; i++)
        {
            DetectionCandidate candidate = candidates[i];
            if (candidate.StartIndex >= 0
                && candidate.Length > 0
                && candidate.StartIndex + candidate.Length <= inputLength)
            {
                valid.Add(candidate);
            }
        }

        if (valid.Count == 0)
        {
            return [];
        }

        valid.Sort(static (left, right) =>
        {
            int lengthCmp = right.Length.CompareTo(left.Length);
            if (lengthCmp != 0)
            {
                return lengthCmp;
            }

            int priorityCmp = right.Priority.CompareTo(left.Priority);
            if (priorityCmp != 0)
            {
                return priorityCmp;
            }

            return left.StartIndex.CompareTo(right.StartIndex);
        });

        var accepted = new List<DetectionCandidate>(valid.Count);
        for (int i = 0; i < valid.Count; i++)
        {
            DetectionCandidate candidate = valid[i];
            if (!OverlapsAny(candidate, accepted))
            {
                accepted.Add(candidate);
            }
        }

        accepted.Sort(static (left, right) => left.StartIndex.CompareTo(right.StartIndex));
        return accepted;
    }

    private static bool OverlapsAny(DetectionCandidate candidate, List<DetectionCandidate> accepted)
    {
        int candStart = candidate.StartIndex;
        int candEnd = candStart + candidate.Length;

        for (int i = 0; i < accepted.Count; i++)
        {
            DetectionCandidate existing = accepted[i];
            int existStart = existing.StartIndex;
            int existEnd = existStart + existing.Length;

            if (candStart < existEnd && existStart < candEnd)
            {
                return true;
            }
        }

        return false;
    }
}