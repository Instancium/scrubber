namespace Instancium.Scrubber.Checksums;

using System;
using System.Collections.Generic;
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Models;

/// <summary>
/// Validates numeric identifiers (such as payment card numbers) using the standard Luhn mod-10 algorithm.
/// </summary>
public sealed class LuhnChecksumValidator : IChecksumValidator
{
    /// <inheritdoc />
    public string AlgorithmName => "luhn";

    /// <inheritdoc />
    public bool IsValid(string candidate, ChecksumDefinition? definition = null)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        Span<int> digits = stackalloc int[64];
        int count = 0;

        for (int i = 0; i < candidate.Length; i++)
        {
            char ch = candidate[i];
            if (ch is >= '0' and <= '9')
            {
                if (count >= digits.Length)
                {
                    return false;
                }

                digits[count++] = ch - '0';
            }
            else if (ch is not ' ' and not '-')
            {
                return false;
            }
        }

        if (count < 2)
        {
            return false;
        }

        int sum = 0;
        bool shouldDouble = false;
        for (int i = count - 1; i >= 0; i--)
        {
            int digit = digits[i];
            if (shouldDouble)
            {
                digit *= 2;
                if (digit > 9)
                {
                    digit -= 9;
                }
            }

            sum += digit;
            shouldDouble = !shouldDouble;
        }

        return sum % 10 == 0;
    }
}

/// <summary>
/// Validates ISO 7064 Mod-97-10 identifiers (such as IBAN numbers) by relocating the leading
/// 4 characters to the end, expanding ASCII letters (<c>A=10 .. Z=35</c>), and asserting remainder <c>1</c>.
/// </summary>
public sealed class Mod97ChecksumValidator : IChecksumValidator
{
    /// <inheritdoc />
    public string AlgorithmName => "mod97";

    /// <inheritdoc />
    public bool IsValid(string candidate, ChecksumDefinition? definition = null)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        Span<char> compact = stackalloc char[64];
        int length = 0;

        for (int i = 0; i < candidate.Length; i++)
        {
            char ch = candidate[i];
            if (ch is ' ' or '-')
            {
                continue;
            }

            if (!char.IsAsciiLetterOrDigit(ch) || length >= compact.Length)
            {
                return false;
            }

            compact[length++] = char.ToUpperInvariant(ch);
        }

        if (length < 5)
        {
            return false;
        }

        int remainder = 0;
        for (int i = 0; i < length; i++)
        {
            char ch = compact[(i + 4) % length];
            if (ch is >= '0' and <= '9')
            {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
            else
            {
                int value = ch - 'A' + 10;
                remainder = (remainder * 10 + (value / 10)) % 97;
                remainder = (remainder * 10 + (value % 10)) % 97;
            }
        }

        return remainder == 1;
    }
}

/// <summary>
/// Evaluates parametric weighted-modulo checksums defined in declarative JSON Rule Packs,
/// including chained <see cref="ChecksumDefinition.AdditionalChecks"/> for multi-digit control suffixes.
/// WHY PARAMETRIC: allows regional tax, banking, and corporate ID validation purely through
/// JSON configuration without hardcoding country-specific formats in Core.
/// </summary>
public sealed class WeightedModChecksumValidator : IChecksumValidator
{
    /// <inheritdoc />
    public string AlgorithmName => "weighted_mod";

    /// <inheritdoc />
    public bool IsValid(string candidate, ChecksumDefinition? definition = null)
    {
        if (string.IsNullOrWhiteSpace(candidate) || definition is null)
        {
            return false;
        }

        Span<int> digits = stackalloc int[64];
        int count = ExtractDigits(candidate, digits);
        if (count == 0)
        {
            return false;
        }

        return EvaluateSingleAndChained(digits[..count], definition);
    }

    /// <summary>
    /// Validates the structural integrity of a <c>weighted_mod</c> definition at Rule Pack load time.
    /// </summary>
    /// <param name="definition">The checksum definition to validate.</param>
    /// <param name="error">Human-readable validation error when invalid.</param>
    /// <returns><c>true</c> if structurally valid; otherwise <c>false</c>.</returns>
    internal static bool TryValidateDefinition(ChecksumDefinition definition, out string? error)
    {
        if (definition.Weights is not { Count: > 0 })
        {
            error = "weighted_mod checksum requires a non-empty 'weights' array.";
            return false;
        }

        if (definition.Modulo is not int modulo || modulo < 2)
        {
            error = "weighted_mod checksum requires 'modulo' >= 2.";
            return false;
        }

        if (definition.SecondaryModulo is int secondary && secondary < 2)
        {
            error = "weighted_mod checksum 'secondaryModulo' must be >= 2 when specified.";
            return false;
        }

        if (definition.CheckDigitIndex is not int checkIndex || checkIndex < 0)
        {
            error = "weighted_mod checksum requires a non-negative 'checkDigitIndex'.";
            return false;
        }

        if (definition.AdditionalChecks is { Count: > 0 })
        {
            for (int i = 0; i < definition.AdditionalChecks.Count; i++)
            {
                ChecksumDefinition sub = definition.AdditionalChecks[i];
                if (!TryValidateDefinition(sub, out error))
                {
                    return false;
                }
            }
        }

        error = null;
        return true;
    }

    private static bool EvaluateSingleAndChained(ReadOnlySpan<int> digits, ChecksumDefinition definition)
    {
        if (!EvaluateSingle(digits, definition))
        {
            return false;
        }

        if (definition.AdditionalChecks is { Count: > 0 })
        {
            for (int i = 0; i < definition.AdditionalChecks.Count; i++)
            {
                if (!EvaluateSingleAndChained(digits, definition.AdditionalChecks[i]))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool EvaluateSingle(ReadOnlySpan<int> digits, ChecksumDefinition definition)
    {
        if (definition.Weights is not { Count: > 0 } weights
            || definition.Modulo is not int modulo
            || modulo < 2
            || definition.CheckDigitIndex is not int checkIndex
            || checkIndex < 0
            || checkIndex >= digits.Length
            || digits.Length < weights.Count)
        {
            return false;
        }

        long sum = 0;
        for (int i = 0; i < weights.Count; i++)
        {
            sum += (long)digits[i] * weights[i];
        }

        int remainder = (int)(((sum % modulo) + modulo) % modulo);
        if (definition.InvertRemainder)
        {
            remainder = (modulo - remainder) % modulo;
        }

        if (definition.SecondaryModulo is int secondary && secondary >= 2)
        {
            remainder %= secondary;
        }

        return remainder == digits[checkIndex];
    }

    private static int ExtractDigits(string candidate, Span<int> destination)
    {
        int count = 0;
        for (int i = 0; i < candidate.Length; i++)
        {
            char ch = candidate[i];
            if (ch is >= '0' and <= '9')
            {
                if (count >= destination.Length)
                {
                    return 0;
                }

                destination[count++] = ch - '0';
            }
        }

        return count;
    }
}

/// <summary>
/// Thread-safe registry mapping algorithm identifiers to built-in and custom <see cref="IChecksumValidator"/> instances.
/// </summary>
public sealed class ChecksumRegistry
{
    private readonly Dictionary<string, IChecksumValidator> _validators = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Initializes a new <see cref="ChecksumRegistry"/> preloaded with <c>luhn</c>, <c>mod97</c>,
    /// and <c>weighted_mod</c> validators plus optional custom C# extensions.
    /// </summary>
    /// <param name="customValidators">Optional custom checksum validators to register.</param>
    public ChecksumRegistry(IEnumerable<IChecksumValidator>? customValidators = null)
    {
        RegisterInternal(new LuhnChecksumValidator());
        RegisterInternal(new Mod97ChecksumValidator());
        RegisterInternal(new WeightedModChecksumValidator());

        if (customValidators is not null)
        {
            foreach (IChecksumValidator validator in customValidators)
            {
                ArgumentNullException.ThrowIfNull(validator);
                RegisterInternal(validator);
            }
        }
    }

    /// <summary>
    /// Resolves a registered checksum validator by case-insensitive algorithm name.
    /// </summary>
    /// <param name="algorithmName">The algorithm identifier.</param>
    /// <returns>The matching <see cref="IChecksumValidator"/>, or <c>null</c> if unknown.</returns>
    public IChecksumValidator? Resolve(string? algorithmName)
    {
        if (string.IsNullOrWhiteSpace(algorithmName))
        {
            return null;
        }

        return _validators.TryGetValue(algorithmName.Trim(), out IChecksumValidator? validator)
            ? validator
            : null;
    }

    /// <summary>
    /// Evaluates a candidate token against a <see cref="ChecksumDefinition"/>.
    /// </summary>
    /// <param name="candidate">Raw matched token text.</param>
    /// <param name="definition">Checksum specification.</param>
    /// <returns><c>true</c> if the resolved validator accepts the candidate; otherwise <c>false</c>.</returns>
    public bool Validate(string candidate, ChecksumDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        IChecksumValidator? validator = Resolve(definition.Algorithm);
        return validator is not null && validator.IsValid(candidate, definition);
    }

    private void RegisterInternal(IChecksumValidator validator)
    {
        if (string.IsNullOrWhiteSpace(validator.AlgorithmName))
        {
            throw new ArgumentException("IChecksumValidator.AlgorithmName must not be empty.", nameof(validator));
        }

        _validators[validator.AlgorithmName.Trim()] = validator;
    }
}