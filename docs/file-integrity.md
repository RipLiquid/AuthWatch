# File integrity monitoring (FIM-001)

AuthWatch incorporates the HashGuard monitoring approach by RipLiquid. The scanner recursively compares SHA-256 hashes of regular files against a trusted snapshot. It reports new, modified, and deleted files, including previous and current hashes, without recording file contents in the report.

## Create a baseline and scan

Run the following commands from the repository root on a directory you own or have permission to monitor. This example creates a disposable sample file in a dedicated directory under ignored `data/`.

```bash
python -c "from pathlib import Path; p=Path('data/fim_sample'); p.mkdir(parents=True, exist_ok=True); (p/'service.conf').write_text('enabled=true', encoding='utf-8')"
python src/integrity_checker.py baseline --directory data/fim_sample --baseline data/fim_baseline.json --host lab-host-01
python -c "from pathlib import Path; Path('data/fim_sample/service.conf').write_text('enabled=false', encoding='utf-8')"
python src/integrity_checker.py scan --directory data/fim_sample --baseline data/fim_baseline.json --output data/file_changes.jsonl
```

The scan reports one modified file. The baseline is preserved, and the JSONL output contains one event. Use `--replace` on the `baseline` command only when refreshing a reviewed, trusted snapshot deliberately. Run scans with separate output paths if you want to retain a record of each scan. A new scan to the same output path replaces the previous report.

Baseline and output paths must be outside the monitored directory. Keep the baseline in a location where only trusted operators can modify it. Run scans against stable files and directories. The scanner rejects symbolic links, reparse points, nonregular files, and incomplete scans.

## Analyze file changes on their own

```bash
python src/init_db.py --integrity-only --integrity-events data/file_changes.jsonl --database data/fim_sample.db
python src/run_detections.py --database data/fim_sample.db --output data/fim_findings.json
```

The `--integrity-only` option imports file changes without generating or requiring synthetic authentication logs. The resulting JSON report includes FIM-001 findings. To also analyze matching authentication records, load them into the same database using `--auth-csv PATH`. See the [correlation guide](detections/authentication-file-integrity-correlation.md).

Reimporting identical integrity events is safe. Events are identified by `event_id` and retained in the database. A different payload with the same event ID is rejected.

## Data format

The versioned JSON baseline has `schema_version` (currently `1`), `algorithm` (`sha256`), `created_at` in UTC, `host`, `root` as a canonical absolute directory path, and `files`, the mapping from root-relative POSIX-style file paths to SHA-256 digests.

The UTF-8 JSONL event file uses one JSON object per changed file. Unchanged files appear in the scan's summary only.

| Field | Meaning |
|---|---|
| `event_id` | Deterministic SHA-256 identifier for the event fields |
| `timestamp` | Scan observation time in UTC (`YYYY-MM-DD HH:MM:SS`) |
| `host` | Host identifier recorded in the baseline |
| `path` | Root-relative file path, with `/` separators |
| `change_type` | `MODIFIED`, `NEW`, or `DELETED` |
| `previous_sha256` | Saved SHA-256 hash, or `null` for a new file |
| `current_sha256` | Observed SHA-256 hash, or `null` for a deleted file |

Both the baseline and scan commands default to the current UTC time. The optional `--observed-at "YYYY-MM-DD HH:MM:SS"` argument supports explicit timestamps for reproducible synthetic fixtures. A scan timestamp must be at or after its baseline timestamp.

## Investigation and limitations

- Confirm the baseline was created from a known and approved file state.
- Review whether each change corresponds to an authorized deployment or maintenance action before escalating it.
- Retain trusted baseline snapshots and scan reports with appropriate access controls. Paths, hashes, host names, and other event metadata can still be sensitive.
- The scan records when it observed a change. The underlying modification may have occurred earlier. It cannot observe transient changes that are undone between scans, file access, or the identity of the process or account that caused a change.

For Splunk import and searches, see [Splunk setup](splunk-setup.md).
