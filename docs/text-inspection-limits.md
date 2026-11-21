# Text attachment inspection limits

SecureChat scans supported plain text and source files incrementally. It does
not load a whole large file into memory or send the whole file to Ollama.

| Setting | Environment variable | Default | Hard maximum | Purpose |
| --- | --- | ---: | ---: | --- |
| Input bytes | `SECURECHAT_MAX_TEXT_FILE_BYTES` | 32 MiB | 128 MiB | Maximum source bytes scanned per text file. Files that exceed it remain partial. |
| Read chunk | `SECURECHAT_TEXT_INSPECTION_CHUNK_BYTES` | 64 KiB | 256 KiB | Maximum bytes held for one incremental scan step. |
| Retained text | `SECURECHAT_MAX_TEXT_RETAINED_CHARS` | 250,000 | 2,000,000 | Maximum source characters retained as evidence excerpts. Large files retain beginning, middle, and end sections. |
| In-memory full-text threshold | `SECURECHAT_MAX_TEXT_IN_MEMORY_CHARS` | 250,000 | 2,000,000 | Maximum text size sent through whole-string structured parsers. Larger files use streaming static checks. |
| Boundary overlap | `SECURECHAT_TEXT_SCAN_OVERLAP_CHARS` | 4,096 | 32,768 | Context retained between chunks so bounded indicators can span a read boundary. |
| Detailed evidence records | `SECURECHAT_MAX_TEXT_STREAM_EVIDENCE` | 500 | 5,000 | Maximum correlated evidence excerpts retained from a large file. Reaching this limit reports partial inspection. |
| Structured nesting | `SECURECHAT_MAX_TEXT_NESTING_DEPTH` | 128 | 512 | Maximum JSON/XML nesting for whole-text validation. |

The analyzer also honors `SECURECHAT_MAX_FILE_PROCESSING_SECONDS` (600 seconds
by default, capped at 1,800 seconds) and the shared priority/non-priority
analysis deadlines. CSV parsing is bounded by `SECURECHAT_MAX_CSV_URL_ROWS`
(500,000 rows by default, capped at 5,000,000).

The shared file-analysis deadline applies to every chunk. Results record source
bytes, decoded characters inspected, characters retained, bytes omitted,
chunks processed, parser status, and any stop reason. A character count for
unread bytes is unknown and is reported as unavailable; the exact omitted byte
count is still recorded.

Plain text and source files can finish static scanning while only a bounded set
of excerpts is retained. CSV syntax and recognized URL-column datasets are
processed row by row, subject to the configured CSV row limit. Large JSON and
XML files still receive incremental static-text checks, but their full syntax
validation is not attempted once the in-memory full-text threshold is exceeded;
those results remain partial and explain the skipped parser check. Malformed
text decoding, parser failures, deadlines, and byte/evidence limits also remain
partial or failed rather than being treated as clearance.

The local model receives only the existing bounded attachment excerpts (12,000
characters by default, selected from at most six source windows) and has a
configured request timeout. Model coverage is reported separately from static
file coverage. A complete static scan does not imply that Ollama reviewed every
source character, and a partial model review does not erase deterministic
findings collected from the scanned chunks.

Uploaded scripts, macros, executables, and binaries are never executed.

Supported security logs use their own streaming event rules and bounded model
summaries. Their recorded alerts, scan coverage, model verification, and
limitations remain separate; see the
[security-log analysis contract](security-log-analysis-implementation-and-verification.md).
