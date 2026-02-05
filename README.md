# jsonaudit 📋

**JSON File Quality Auditor — find data problems without a schema.**

Schema-free quality analysis of JSON files. Detects structural issues, data inconsistencies, and security risks using only the data itself. No schema definition required.

## Why This Exists

JSON Schema validates against a spec you wrote. But what if you don't have a schema? Or the schema is wrong? jsonaudit analyzes JSON files for problems that exist regardless of any schema:

- **Duplicate keys** — valid JSON, but causes silent data loss
- **Inconsistent array types** — `[1, "two", 3]` breaks parsers
- **Sensitive data** — passwords, API keys in config files
- **Deep nesting** — 15 levels deep causes parser/memory issues
- **Mixed object shapes** — some users have `email`, some don't
- **Mixed date formats** — `2026-01-01` next to `01/15/2026`
- **Numeric precision** — integers that JavaScript can't handle

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/jsonaudit/main/jsonaudit.py
chmod +x jsonaudit.py
```

Python 3.9+. Zero dependencies.

## Quick Start

```bash
python3 jsonaudit.py data.json
python3 jsonaudit.py --json api_response.json
python3 jsonaudit.py --ci --threshold B configs/
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| **JA01** | High | Duplicate keys (silent data loss) |
| **JA02** | Medium | Deep nesting (>10 levels) |
| **JA03** | Medium | Very large string values (>100K chars) |
| **JA04** | Medium | Mixed types in arrays |
| **JA05** | Medium | Inconsistent object shapes in arrays |
| **JA06** | Low | Empty objects/arrays |
| **JA07** | Med/Low | High null rate |
| **JA08** | Info | Very large arrays (>10K elements) |
| **JA10** | Med/Low | Numeric precision issues (>2^53) |
| **JA11** | Info | Single-element arrays |
| **JA12** | Low | Mixed key naming (camelCase + snake_case) |
| **JA13** | High | Sensitive data (passwords, API keys) |
| **JA14** | Medium | Mixed date formats |
| **JA15** | Info | Very large file |

## Companion Tools

Part of the data quality suite:
- **[csvlint](https://github.com/kriskimmerle/csvlint)** — CSV file quality auditor

## Zero Dependencies

Single Python file. Uses only `json` from stdlib.

## License

MIT
