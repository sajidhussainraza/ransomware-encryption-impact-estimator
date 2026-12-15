# Checks

## Network segmentation not enforced

Key `segmentation_enforced`, severity critical, weight 20. Flat networks let one host encrypt the whole estate. Fix: Segment by function with deny-by-default east-west rules.

## No identity tiering

Key `identity_tiering`, severity critical, weight 18. One phished admin account reaches servers and backups alike. Fix: Tier admin identities and block tier crossing at logon.

## Shared drives are estate-wide

Key `shared_drive_scope_limited`, severity high, weight 14. Writable shares are the fastest encryption multiplier. Fix: Scope shares to teams and make reference data read-only.

## Backups reachable from the domain

Key `backup_isolated_from_domain`, severity high, weight 16. Domain-joined backup servers encrypt with everything else. Fix: Isolate backup infrastructure from production identity.

## EDR coverage incomplete

Key `edr_coverage_complete`, severity high, weight 12. Unmonitored hosts are where encryption starts unnoticed. Fix: Close EDR gaps and alert on agent tampering.

## Sensitive data not mapped

Key `sensitive_data_mapped`, severity medium, weight 8. Double-extortion impact cannot be estimated without a data map. Fix: Map sensitive data stores and their owners.

## Recovery dependencies not mapped

Key `recovery_dependencies_mapped`, severity medium, weight 8. Restoring out of order wastes the recovery window. Fix: Map identity, network and application recovery order.

## Impact estimate not reviewed recently

Key `impact_review_recent`, severity low, weight 4. Stale estimates mislead insurance and board decisions. Fix: Review the estimate after major estate changes.
