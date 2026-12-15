# Lab Guide

1. Copy `examples/sample-exposed.json` and replace the synthetic values with your declared asset group posture.
2. Run `python3 ransomware_encryption_impact_estimator.py your-file.json` and read findings most severe first.
3. Fix critical and high findings, re-run, and gate CI with `--fail-below 75`.
4. Verify every declaration against the live system; this tool audits declarations, not reality.
