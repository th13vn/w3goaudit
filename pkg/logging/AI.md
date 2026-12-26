# pkg/logging - Scan-Local Logging

## Purpose

Provides the immutable verbose-logging configuration shared by one scan. Each
scan constructs its own `*Logger` and injects it through reader, builder,
engine, database-load, and report options, preventing output and enabled-state
cross-talk between concurrent scans.

## API

- `New(enabled, writer)` creates a logger; a nil writer becomes `io.Discard`.
- `Disabled()` creates an explicitly silent logger.
- `(*Logger).Enabled()` reports the immutable enabled state.
- `(*Logger).Printf()` writes one newline-terminated message. Writes through a
  logger are mutex-serialized, so concurrent stages cannot interleave output.

The full-report CLI writes a log even without verbose terminal output.
Review and terminal-only profiles do not create a log file. Never log
credentials or include private scan logs in an issue or release.

## Construction

All components use option-based constructors and injected loggers. Package-global verbose APIs were removed.

## Change Checklist

- Keep `Logger` configuration immutable after construction.
- Keep writes serialized and newline terminated.
- Pass one logger through nested scan objects instead of constructing new ones.
- Run `go test -race ./pkg/logging` after changes.
