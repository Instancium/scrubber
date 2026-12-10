# Instancium.Scrubber

Zero-AI, country-agnostic deterministic secret and PII scrubbing library for `.NET 10` with declarative JSON Rule Packs, mandatory anti-ReDoS enforcement, and strictly RAM-only reversible tokenization (`Scrub -> Frontier LLM -> Rehydrate`).

## Architecture & Guarantees

* **Zero Dependencies & Zero AI:** Targets pure `net10.0` using only the .NET BCL (`System.Text.Json`, `[GeneratedRegex]`). No ML runtimes, no external packages, no network calls, and zero disk writes.
* **Country-Agnostic Core:** Ships strictly universal detectors out of the box — PEM private keys, JWTs, API key prefixes, HTTP auth headers, URI/connection-string credentials, `.env`/JSON/YAML secret assignments, Shannon entropy, emails, IPv4/IPv6, Luhn payment cards, and ISO 7064 Mod-97 IBANs.
* **Declarative JSON Rule Packs (Vectra Pattern):** Add regional tax/ID validators or corporate pattern rules via JSON without modifying Core:
  * Mandatory `RegexOptions.NonBacktracking` compilation + hard per-rule timeout (`100 ms` default) preventing ReDoS.
  * Context-keyword windows (`contextKeywords` + `windowChars`).
  * Built-in checksum primitives: `luhn`, `mod97`, and parametric `weighted_mod` (including multi-digit chained checks).
  * Tiered precedence (`Default -> Config -> Policy`) so enterprise policy packs cannot be overridden by user config.
* **C# Extension Hooks:** Plug custom detectors and checksums via `IScrubberDetector` and `IChecksumValidator`.
* **RAM-Only Reversible Sessions:** `IScrubSession` keeps placeholder mappings strictly in memory, purges them on `Clear()` / `Dispose()`, and supports `Rehydrate(text)` with diagnostics for missing or mutated placeholders.

## Quick Start

```csharp
using Instancium.Scrubber.Contracts;
using Instancium.Scrubber.Engine;
using Instancium.Scrubber.Models;

var engine = new ScrubberEngine();
using IScrubSession session = engine.CreateSession();

session.AddLiteral("Contoso Holdings Ltd.", "ORG");

ScrubResult scrubbed = engine.Scrub(
    "Send report for Contoso Holdings Ltd. to alice@contoso.example.",
    session);

// scrubbed.SanitizedText -> "Send report for [ORG_1] to [EMAIL_1]."

RehydrateResult restored = session.Rehydrate(
    "Approved for [ORG_1]; confirmation sent to [EMAIL_1].");
```

## Declarative JSON Rule Pack Example

```json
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
    }
  ],
  "literals": [
    { "value": "Project Codename", "tagPrefix": "PROJECT", "caseSensitive": false }
  ]
}
```

## Build & Test

```bash
dotnet build Instancium.Scrubber.slnx -c Release
dotnet test Instancium.Scrubber.slnx -c Release
dotnet pack src/Instancium.Scrubber/Instancium.Scrubber.csproj -c Release
```