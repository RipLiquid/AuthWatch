# Automated file integrity monitoring

The polling monitor uses the same trusted SHA-256 baseline as one-time scans. It records newly observed differences and can import them directly into an AuthWatch SQLite database.

## Start monitoring

Create a baseline of a directory you manage. The monitored directory, baseline, event output and optional database should be chosen explicitly. The baseline and generated outputs belong outside the monitored directory.

```bash
authwatch integrity baseline --directory data/sample --baseline data/baseline.json --host lab-host
authwatch monitor --directory data/sample --baseline data/baseline.json --output-dir data/monitor --interval-seconds 60 --database data/authwatch.db
```

The monitor continues until interrupted with Ctrl+C. Use `--count 3` to run three scans and exit, or `--count 1` for a scheduler job. The command also works as `python src/monitor.py` from the source checkout.

Each successful scan creates a sequential `scan-000001.jsonl` file in the output directory. These JSON Lines files use the standard FIM event format; a file is empty when there are no new observations. The optional `--database` argument imports the changes with the normal idempotent integrity importer, so `authwatch detect --database data/authwatch.db` includes them along with any previously imported authentication data.

## State and repeated observations

The monitor stores local state in `monitor-state.json`. An unchanged difference from the baseline is reported once, even across monitor restarts. If a difference changes again, or the file returns to its baseline state and the difference later recurs, a new observation is emitted. Refreshing the trusted baseline explicitly also resets the difference history used for suppression.

The monitor uses an operating-system lock to serialize state updates and rejects hard-linked or symbolic-link state and database files. A pending observation is saved before export and import, and can be retried safely by running the same command with the same database option after resolving an error. Retain the state with the associated event files, and use a separate output directory when monitoring a different baseline or root.

## Scope

This is scheduled snapshot comparison, so changes between scans can go unnoticed. An observation timestamp represents when a scan detected a difference, rather than the time or identity of the underlying change. A baseline should be created from verified file content and protected against unauthorized replacement. The monitor never automatically approves observed changes.
