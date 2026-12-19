# Validation and reproducibility

## Local source validation

Use Python 3.12, 3.13 or 3.14. From the repository root, run:

```bash
python src/generate_logs.py
python src/init_db.py
python src/run_detections.py
python src/demo_integrated.py
python -m unittest discover -s tests -v
python src/evaluation.py --seeds 42 43 44 --output data/evaluation.json
```

The default authentication generation uses seed 42. The integrated demo generates an isolated database and findings report in `data/integrity_demo/`.

| Expected integrated-demo evidence | Value |
|---|---|
| Authentication events | 50,064 |
| File integrity events | 3, one each modified, deleted and new |
| Possible account compromise | `admin` on `auth-server-01`, source `198.51.100.41` |
| Correlations | Three observed changes on the same host, 55 seconds after the suspicious success |

The tests exercise positive and negative detection conditions, integrity baseline and scan behaviour, ingestion compatibility, and repeatable integrated findings. Evaluation uses ground truth from synthetic scenarios, separate from the detection rules. See the evaluation JSON for the seed, expected scenarios, matches, false positives, misses and aggregate performance, and the [reliability evaluation](detections/reliability-evaluation.md) for default results and configuration. Synthetic evaluation measures these known scenarios and is not an estimate of real-world attack prevalence or detection rates.

## Validate released artifacts

The [GitHub Releases page](https://github.com/RipLiquid/AuthWatch/releases) provides a source ZIP, a wheel, an sdist and a checksum list from v1.1.0 onward. Compare SHA-256 digests with `SHA256SUMS` before installing. On Linux, from the directory containing the downloaded artifacts:

```bash
sha256sum --check SHA256SUMS
```

On PowerShell, calculate a file's SHA-256 for comparison:

```powershell
Get-FileHash -Algorithm SHA256 .\authwatch-1.1.0-py3-none-any.whl
```

Install the wheel with `python -m pip install ./authwatch-1.1.0-py3-none-any.whl` in a fresh virtual environment. From a separate working directory, run `authwatch --version`, `authwatch demo`, and `python -m authwatch evaluate --seeds 42 --output data/evaluation.json`. The installed command writes generated data relative to the working directory. Source scripts keep the repository-relative defaults.

## Continuous integration evidence

The [CI workflow](../.github/workflows/ci.yml) tests source execution across Python 3.12–3.14 on Ubuntu and Windows, builds and installs both Python distributions outside the checkout, and scans the source and Git history for secrets. CI retains synthetic evaluation and integrated-demo JSON results as workflow artifacts. The [release workflow](../.github/workflows/release.yml) verifies the source archive and installs the wheel and sdist before publishing release checksums.

The [integrated Dashboard Studio definition](authwatch-integrated-dashboard.json) and SPL examples use the same event streams, but their configuration and timing should be checked separately in a Splunk test environment. See [Splunk setup](splunk-setup.md).
