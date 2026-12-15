<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Encryption Impact Estimator banner" width="1280">
</p>

<h1 align="center">Ransomware Encryption Impact Estimator</h1>

<p align="center"><strong>Estimate declared ransomware encryption impact from asset exposure: shared drives, identity reach, segmentation, backup isolation and recovery dependencies. Dependency-free Python CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

Know the blast radius before the encryption starts. This tool turns a declared asset group posture into a scored,
ranked fix list a reviewer can gate in CI, instead of a spreadsheet nobody
re-reads. Domain: ransomware.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, probes
> a host, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 ransomware_encryption_impact_estimator.py examples/sample-hardened.json
python3 ransomware_encryption_impact_estimator.py examples/sample-exposed.json --format json
python3 ransomware_encryption_impact_estimator.py examples/sample-critical.json --format csv --output report.csv
python3 ransomware_encryption_impact_estimator.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "asset_groups": [
    {"id": "asset-group-1", "criticality": "critical",
     "segmentation_enforced": true, "identity_tiering": false}
  ]
}
```

Each asset group declares the controls below as true/false (missing counts
as false). `criticality` is one of critical, high, medium, low and weights
that item in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `segmentation_enforced` | critical | 20 | Network segmentation not enforced |
| `identity_tiering` | critical | 18 | No identity tiering |
| `shared_drive_scope_limited` | high | 14 | Shared drives are estate-wide |
| `backup_isolated_from_domain` | high | 16 | Backups reachable from the domain |
| `edr_coverage_complete` | high | 12 | EDR coverage incomplete |
| `sensitive_data_mapped` | medium | 8 | Sensitive data not mapped |
| `recovery_dependencies_mapped` | medium | 8 | Recovery dependencies not mapped |
| `impact_review_recent` | low | 4 | Impact estimate not reviewed recently |

## Scoring

Per item: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
https://cyberlegends.org

## License

MIT. See `LICENSE`.
