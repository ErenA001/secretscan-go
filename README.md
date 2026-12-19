# secretscan-go

A fast, dependency-free Go CLI that scans directories for accidentally
committed secrets (API keys, tokens, private keys) using **regex rules plus
Shannon entropy analysis**, with **masked output** and **CI-friendly exit codes**.

Only the Go standard library is used.

## Features

- Recursive scan with `filepath.WalkDir`; skips `.git`, `node_modules`, `vendor`, lock files and binary files automatically.
- Rule-based detection: AWS Access Key ID, GitHub tokens, Slack tokens, Google API keys, JWTs, PEM private key headers.
- Second stage: Shannon entropy flags random-looking base64/hex strings; the threshold is configurable.
- **Findings are always masked** (`AKIA************MPLE`), so the tool never becomes a leak source itself.
- False-positive control: inline `secretscan:ignore` comment and a `.secretscanignore` file.
- Text and JSON output; exit code `1` when something is found.
- Bounded worker pool (one goroutine per file, limited by `-workers`) and a deterministic, sorted report.
- **Minified bundles are fully scanned:** lines of any length are read in 64 KiB chunks with a 512-byte overlap, so one huge line cannot hide secrets (and uses little memory).
- Table-driven unit tests, end-to-end tests on `testdata/`, and a benchmark.

## Architecture

```mermaid
flowchart LR
    CLI[cmd/secretscan<br/>flags, exit codes] --> Scan
    subgraph scanner package
        Scan[Scan] --> Walker[walkTree<br/>filepath.WalkDir]
        Walker -->|jobs channel| Pool[Worker pool<br/>N goroutines]
        Pool --> File[scanFile<br/>binary sniff + chunked reader]
        File --> Line[scanLine]
        Line --> Rules[Stage 1: regex rules]
        Line --> Entropy[Stage 2: Shannon entropy]
        Rules --> Mask[Mask]
        Entropy --> Mask
        Pool -->|results channel| Collect[Collect + sort]
    end
    Ignore[.secretscanignore<br/>inline marker] --> Walker
    Ignore --> Line
    Collect --> Report[WriteText / WriteJSON]
    Report --> CLI
```

## Installation

Requires Go 1.22 or newer.

```bash
git clone https://github.com/ErenA001/secretscan-go.git
cd secretscan-go
go build -o secretscan ./cmd/secretscan
# or
go install github.com/ErenA001/secretscan-go/cmd/secretscan@latest
```

## Usage

Flags must come **before** the path (standard `flag` package behaviour).

```bash
# Scan the current directory
./secretscan

# Scan a specific directory, JSON output
./secretscan -format json ./my-project

# Rules only, no entropy stage
./secretscan -no-entropy .

# Be stricter or looser about random-looking strings
./secretscan -entropy-threshold 4.2 .

# Use 4 workers and a custom ignore file
./secretscan -workers 4 -ignore-file ci/ignore.txt .
```

Example output:

```text
config.env:2: [aws-access-key-id] AKIA************MPLE
src/app.js:14: [high-entropy-string] aZ3k************************D0fG (entropy 5.00)
2 finding(s) in 31 file(s) scanned
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-format` | `text` | `text` or `json` |
| `-entropy-threshold` | `4.5` | Entropy threshold in bits per character, in `(0, 8]` |
| `-no-entropy` | `false` | Disable the entropy stage |
| `-workers` | `0` | Parallel workers (`0` = number of CPUs) |
| `-max-size` | `5242880` | Skip files larger than this many bytes |
| `-ignore-file` | `<root>/.secretscanignore` | Ignore file with path patterns |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, nothing found |
| `1` | Scan completed, at least one secret found |
| `2` | Usage or runtime error |

### Suppressing false positives

Inline, on the line itself:

```go
exampleKey := "AKIAIOSFODNN7EXAMPLE" // secretscan:ignore
```

Or in `.secretscanignore`:

```text
# comment
*.md
testdata/
docs/internal/
```

Hex strings such as commit SHAs can trigger the entropy stage; add the file to
`.secretscanignore` or use `-no-entropy` when that is too noisy.

## Tests

```bash
go vet ./...
go test -race ./...
go test -bench . -benchmem ./internal/scanner
```

## Limitations

- Pattern matching cannot be perfect: expect some false positives and misses.
- Only the working tree is scanned; git history is not.
- For lines longer than 64 KiB the inline `secretscan:ignore` marker only covers the chunk it appears in (plus the 512-byte overlap), and a token longer than the overlap that straddles a chunk boundary may be reported twice.
- Detection of a leaked credential means it must be **rotated**, not just deleted from the code.

## Roadmap

Git history mode, rules from a YAML/JSON file, SARIF output for GitHub Code
Scanning, baseline files, a `--staged` pre-commit mode, and rotation advice per
secret type.

## License

MIT
