# agent-output-redactor

Streaming PII and secret redactor for prompts and tool outputs with reversible vault tokens, safe across chunk boundaries.
Built with Python for agentic AI systems and MCP servers, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Streamed output splits secrets across chunks, defeating naive per-chunk regex. This redactor holds back a tail window, redacts only settled text, and keeps a reversible vault.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Redact a stream:

```bash
printf "mail ada@example.com" | agent-output-redactor --vault vault.json
```

3. Restore locally:

```bash
printf "mail [EMAIL_1]" | agent-output-redactor --restore --vault vault.json
```

## Architecture

`StreamingRedactor.feed` buffers input and only emits text older than the holdback window. Settled text runs ordered detectors (API keys, email, cards with Luhn checks, phones, IPv4). `flush` redacts the remainder. The vault maps tokens back to originals.

## Usage

```python
from agent_output_redactor import StreamingRedactor

redactor = StreamingRedactor()
text = redactor.feed(chunk) + redactor.flush()
print(redactor.restore(text))
```

CLI flags: positional `input`, `--holdback`, `--chunk-size`, `--vault`, and `--restore`.

## License

Apache-2.0. See [LICENSE](LICENSE).
