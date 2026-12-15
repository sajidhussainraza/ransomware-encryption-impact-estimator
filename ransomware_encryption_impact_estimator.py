#!/usr/bin/env python3
# Ransomware Encryption Impact Estimator: declared-data audit only. Never connects to a live system.
import argparse, csv, io, json, sys
from pathlib import Path

DESCRIPTION = 'Estimate declared ransomware encryption impact from asset exposure: shared drives, identity reach, segmentation, backup isolation and recovery dependencies. Dependency-free Python CLI.'
TITLE = 'Ransomware Encryption Impact Estimator'
TOOL = 'ransomware-encryption-impact-estimator'
ITEMS_KEY = 'asset_groups'
ITEM_LABEL = 'asset group'
# key, severity, weight, title, detail, fix. True means the control is in place.
CHECKS = [('segmentation_enforced', 'critical', 20, 'Network segmentation not enforced', 'Flat networks let one host encrypt the whole estate.', 'Segment by function with deny-by-default east-west rules.'), ('identity_tiering', 'critical', 18, 'No identity tiering', 'One phished admin account reaches servers and backups alike.', 'Tier admin identities and block tier crossing at logon.'), ('shared_drive_scope_limited', 'high', 14, 'Shared drives are estate-wide', 'Writable shares are the fastest encryption multiplier.', 'Scope shares to teams and make reference data read-only.'), ('backup_isolated_from_domain', 'high', 16, 'Backups reachable from the domain', 'Domain-joined backup servers encrypt with everything else.', 'Isolate backup infrastructure from production identity.'), ('edr_coverage_complete', 'high', 12, 'EDR coverage incomplete', 'Unmonitored hosts are where encryption starts unnoticed.', 'Close EDR gaps and alert on agent tampering.'), ('sensitive_data_mapped', 'medium', 8, 'Sensitive data not mapped', 'Double-extortion impact cannot be estimated without a data map.', 'Map sensitive data stores and their owners.'), ('recovery_dependencies_mapped', 'medium', 8, 'Recovery dependencies not mapped', 'Restoring out of order wastes the recovery window.', 'Map identity, network and application recovery order.'), ('impact_review_recent', 'low', 4, 'Impact estimate not reviewed recently', 'Stale estimates mislead insurance and board decisions.', 'Review the estimate after major estate changes.')]
SEV_ORDER = {"critical":0,"high":1,"medium":2,"low":3}
CRITICALITY = {"critical":3.0,"high":2.0,"medium":1.5,"low":1.0}

def grade_for(s):
    return "A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"

def audit(data):
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    org = data.get("organization", "Unnamed organization")
    if not isinstance(org, str) or not org.strip():
        raise ValueError("'organization' must be a non-empty string")
    items = data.get(ITEMS_KEY)
    if not isinstance(items, list) or not items:
        raise ValueError(f"'{ITEMS_KEY}' must be a non-empty list")
    findings, details, seen = [], [], set()
    weighted = weight_total = 0.0
    total_w = sum(c[2] for c in CHECKS)
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{ITEMS_KEY}[{i}] must be an object")
        iid = item.get("id")
        if not isinstance(iid, str) or not iid.strip():
            raise ValueError(f"{ITEMS_KEY}[{i}]: 'id' must be a non-empty string")
        if iid in seen:
            raise ValueError(f"duplicate id: {iid}")
        seen.add(iid)
        crit = item.get("criticality", "medium")
        if crit not in CRITICALITY:
            raise ValueError(f"{iid}: 'criticality' must be one of {sorted(CRITICALITY)}")
        earned = 0.0
        for key, sev, weight, title, detail, fix in CHECKS:
            v = item.get(key, False)
            if not isinstance(v, bool):
                raise ValueError(f"{iid}: '{key}' must be true or false")
            if v:
                earned += weight
            else:
                findings.append({"severity":sev,"subject":iid,"id":key,
                    "title":title,"detail":detail,"fix":fix})
        score = round(100.0*earned/total_w, 1) if total_w else 0.0
        w = CRITICALITY[crit]
        weighted += score*w; weight_total += w
        details.append({"id":iid,"score":score,"label":crit})
    score = round(weighted/weight_total,1) if weight_total else 0.0
    findings.sort(key=lambda f:(SEV_ORDER[f["severity"]],f["subject"],f["id"]))
    verdict = ("HARDENED" if score>=90 else "SUPERVISED" if score>=75 else
               "EXPOSED" if score>=60 else "UNGUARDED" if score>=40 else "CRITICAL")
    return {"tool":TOOL,"version":"1.0.0","title":TITLE,"organization":org,
            "score":score,"grade":grade_for(score),"verdict":verdict,
            "item_count":len(items),"details":details,"findings":findings}

def render_text(r):
    lines=[r["title"],"="*len(r["title"]),f'Organization: {r["organization"]}',
      f'Score: {r["score"]:.1f}/100  Grade: {r["grade"]}  Verdict: {r["verdict"]}',
      f'Items assessed: {r["item_count"]}  Findings: {len(r["findings"])}',""]
    lines.append("Item scores:")
    for d in r["details"]:
        lines.append(f'  - {d["id"]}: {d["score"]:.1f}/100 ({d["label"]})')
    lines.append("")
    if not r["findings"]:
        lines.append("No findings. Declared posture passes every check in this tool.")
    else:
        lines.append("Findings (most severe first):")
        for f in r["findings"]:
            lines.append(f'[{f["severity"].upper()}] {f["subject"]}: {f["title"]}')
            lines.append(f'  {f["detail"]}'); lines.append(f'  Fix: {f["fix"]}')
    lines += ["","Note: declared-data audit only. Verify declarations against the live system before acting."]
    return "\n".join(lines)+"\n"

def render_csv(r):
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["severity","subject","finding_id","title","detail","fix","score","grade","verdict"])
    if not r["findings"]:
        w.writerow(["pass","","","No findings","","",r["score"],r["grade"],r["verdict"]])
    for f in r["findings"]:
        w.writerow([f["severity"],f["subject"],f["id"],f["title"],f["detail"],f["fix"],r["score"],r["grade"],r["verdict"]])
    return out.getvalue()

def render(r, fmt):
    if fmt=="json": return json.dumps(r, indent=2)+"\n"
    if fmt=="csv": return render_csv(r)
    return render_text(r)

def main(argv=None):
    ap=argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("input", help="Path to declared JSON input")
    ap.add_argument("--format", choices=["text","json","csv"], default="text")
    ap.add_argument("--output", help="Write report to this file instead of stdout")
    ap.add_argument("--fail-below", type=float, default=None, metavar="SCORE",
                    help="Exit 1 if score is below SCORE (CI gate)")
    args=ap.parse_args(argv)
    if args.fail_below is not None and not (0 <= args.fail_below <= 100):
        print("error: --fail-below must be between 0 and 100", file=sys.stderr); return 2
    try:
        data=json.loads(Path(args.input).read_text(encoding="utf-8"))
        report=audit(data)
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr); return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    text=render(report, args.format)
    if args.output:
        try: Path(args.output).write_text(text, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write output: {e}", file=sys.stderr); return 2
    else:
        sys.stdout.write(text)
    if args.fail_below is not None and report["score"] < args.fail_below:
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
