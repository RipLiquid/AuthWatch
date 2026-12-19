# Validation and reproducibility

## Local source validation

Use Python 3.12, 3.13 or 3.14. From the repository root, run:

```bash
python src/generate_logs.py
python src/init_db.py
python src/run_detections.py
python src/demo_integrated.py
python src/demo_integrated.py --advanced --output-dir data/advanced_demo
python -m unittest discover -s tests -v
python src/evaluation.py --seeds 42 43 44 --output data/evaluation.json
python src/evaluation.py --advanced --seeds 42 43 44 --output data/advanced_evaluation.json
```

The default authentication generation uses seed 42. The integrated demo generates an isolated database and findings report in `data/integrity_demo/`.

| Expected integrated-demo evidence | Value |
|---|---|
| Authentication events | 50,064 |
| File integrity events | 3, one each modified, deleted and new |
| Possible account compromise | `admin` on `auth-server-01`, source `198.51.100.41` |
| Correlations | Three observed changes on the same host, 55 seconds after the suspicious success |

The advanced profile is generated separately in `data/advanced_demo/`. With default parameters, it contains 50,091 authentication events, three integrity observations and 19 findings, covering all seven authentication rule IDs along with integrity and correlation evidence. The expanded evaluation covers 75 scenarios and reports 61.9% micro-average precision and 86.7% recall across the seven authentication rules. The 42-scenario core benchmark remains available with its original results. Both benchmarks use synthetic scenarios, so these rates characterize controlled fixtures.

The tests exercise positive and negative detection conditions, integrity baseline and scan behaviour, ingestion compatibility, and repeatable integrated findings. Evaluation uses ground truth from synthetic scenarios, separate from the detection rules. See the evaluation JSON for the seed, expected scenarios, matches, false positives, misses and aggregate performance, and the [reliability evaluation](detections/reliability-evaluation.md) for default results and configuration. Synthetic evaluation measures these known scenarios and is not an estimate of real-world attack prevalence or detection rates.

## Validate released artifacts

The [GitHub Releases page](https://github.com/RipLiquid/AuthWatch/releases) provides a source ZIP, a wheel, an sdist and a checksum list from v1.1.0 onward. Compare SHA-256 digests with `SHA256SUMS` before installing. On Linux, from the directory containing the downloaded artifacts:

```bash
sha256sum --check SHA256SUMS
```

On PowerShell, calculate a file's SHA-256 for comparison:

```powershell
Get-FileHash -Algorithm SHA256 .\authwatch-1.3.0-py3-none-any.whl
```

Install the v1.3 wheel with `python -m pip install ./authwatch-1.3.0-py3-none-any.whl` in a fresh virtual environment. From a separate working directory, run `authwatch --version`, `authwatch demo --advanced --output-dir data/advanced_demo`, and `python -m authwatch evaluate --advanced --seeds 42 --output data/advanced_evaluation.json`. The installed command writes generated data relative to the working directory. Source scripts keep the repository-relative defaults.

## SOC Explorer verification

The [SOC Explorer](https://ripliquid.github.io/AuthWatch/) is a static synthetic-data dashboard. Use the repository checkout, extracted source ZIP, or sdist to test and build a local copy:

```bash
python -m unittest discover -s tests -p test_site.py -v
node --check web/app.js
python tools/build_site.py
```

Open `site-dist/index.html` in a browser. The default Explorer uses the advanced synthetic profile, and `--classic` selects the core profile. The site tests build in a temporary directory, compare displayed totals and evidence with the complete synthetic downloads, verify the publication allowlist and SHA-256 manifest, and confirm repeatable builds. The Pages workflow performs the JavaScript syntax check and publishes only the generated static artifact. See the [Explorer guide](explorer.md) for local investigation and publication details.

## Log adapter and polling monitor validation

The log-import tests use representative native JSONL, Windows XML, Entra JSON and timestamped OpenSSH fixtures. The monitor tests exercise repeated observations, baseline refresh, interruption recovery and output-path protections. The installed-package smoke tests also run an advanced demo, advanced evaluation, log import, database ingestion and a real bounded file-monitor scan outside the checkout. Use the [log import](log-import.md) and [monitoring](monitoring.md) guides to reproduce these commands in a local authorized sample environment.

## Continuous integration evidence

The [CI workflow](../.github/workflows/ci.yml) tests source execution across Python 3.12–3.14 on Ubuntu and Windows, builds and installs both Python distributions outside the checkout, and scans the source and Git history for secrets. CI retains both core and advanced evaluation and integrated-demo JSON results as workflow artifacts. The [release workflow](../.github/workflows/release.yml) verifies the source archive, retains the synthetic verification results separately, and installs the wheel and sdist before publishing release checksums.

The [integrated Dashboard Studio definition](authwatch-integrated-dashboard.json) and SPL examples use the same event streams, but their configuration and timing should be checked separately in a Splunk test environment. See [Splunk setup](splunk-setup.md).
