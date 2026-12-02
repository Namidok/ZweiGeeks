# Tool output fixtures

What each language adapter's parser is tested against. Every test fakes the
tool itself (`conftest.fake_tools`); none of these tools runs in the suite.

| File | Where it came from |
|---|---|
| `semgrep.json` | Real output: semgrep 1.187.0, `src/rules/semgrep.yml`, on small JS/Go/C samples (timing fields removed) |
| `eslint.json` | Real output: ESLint 9.39 `-f json` on a small module (`filePath` anonymised to `/repo/app.js`) |
| everything else | Written by hand from the tool's documented output format, because the tool wasn't installed where these were made. The parser tests prove the mapping to findings, not that a given tool version prints exactly this. |

Secrets in `gitleaks.json` are `REDACTED` (as `gitleaks --redact` prints
them) and the people in it are fictional (`example.invalid`).
