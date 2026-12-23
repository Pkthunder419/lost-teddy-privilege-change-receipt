#!/usr/bin/env python3
"""Compare two offline PostgreSQL privilege metadata manifests."""
import argparse
import datetime as dt
import hashlib
import json
import sys

class Invalid(ValueError):
    pass

def need(condition, message):
    if not condition:
        raise Invalid(message)

def keys(value, expected, context):
    need(type(value) is dict and set(value) == set(expected.split()), f"{context}: unexpected/missing fields")

def name(value):
    return type(value) is str and 0 < len(value) <= 512 and all(c.isprintable() for c in value)

def unique_names(value):
    return type(value) is list and bool(value) and all(name(v) for v in value) and len(set(value)) == len(value)

def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f, object_pairs_hook=no_duplicates)

def validate(m):
    keys(m, "format pg_major roles schemas objects", "manifest")
    need(m["format"] == "privilege-receipt/1", "unsupported manifest version")
    need(type(m["pg_major"]) is int and m["pg_major"] >= 15, "PostgreSQL 15+ required")
    need(unique_names(m["roles"]) and unique_names(m["schemas"]), "non-empty unique roles and schemas required")
    need(type(m["objects"]) is list, "objects must be a list")
    out = {}
    for obj in m["objects"]:
        keys(obj, "schema kind name signature owner privileged search_path grants", "object")
        need(obj["schema"] in m["schemas"] and name(obj["name"]) and name(obj["owner"]), "invalid or out-of-scope object")
        need(obj["kind"] in ("view", "function"), "unsupported object type")
        need(type(obj["privileged"]) is bool, "privileged flag must be Boolean")
        need(type(obj["signature"]) is str and all(c.isprintable() for c in obj["signature"]), "invalid signature")
        need(obj["search_path"] is None or type(obj["search_path"]) is str and all(c.isprintable() for c in obj["search_path"]), "invalid search path")
        need(obj["kind"] != "view" or obj["signature"] == "" and obj["search_path"] is None, "view metadata mismatch")
        need(type(obj["grants"]) is dict and set(obj["grants"]) == set(m["roles"]), "every object must include every scoped role")
        ident = (obj["schema"], obj["kind"], obj["name"], obj["signature"])
        need(ident not in out, "duplicate object")
        for role, grant in obj["grants"].items():
            keys(grant, "schema_usage object_access", "effective grant")
            need(all(type(v) is bool for v in grant.values()), "grants must be booleans")
        out[ident] = obj
    return out

def state(obj, role):
    if obj is None:
        return None
    grant = obj["grants"][role]
    path = obj["search_path"]
    # Missing explicit configuration is definitely mutable; a pinned named schema
    # is not automatically trusted. This tool does not evaluate schema writability.
    path_status = (
        "not-applicable" if obj["kind"] == "view" else
        "not-pinned" if path is None else
        "empty-pinned" if path in ("", '""') else "pinned-review"
    )
    return dict(owner=obj["owner"], privileged=obj["privileged"],
                search_path=path, search_path_status=path_status,
                schema_usage=grant["schema_usage"], object_access=grant["object_access"],
                reachable=grant["schema_usage"] and grant["object_access"])

def signal(s):
    return bool(s and s["reachable"] and s["privileged"])

def compare(before, after):
    a, b = validate(before), validate(after)
    scope = lambda m: (m["pg_major"], sorted(m["roles"]), sorted(m["schemas"]))
    need(scope(before) == scope(after), "scope/version mismatch; cannot compare")
    rows = []
    for ident in sorted(set(a) | set(b)):
        for role in sorted(before["roles"]):
            prev, new = state(a.get(ident), role), state(b.get(ident), role)
            if not signal(prev) and not signal(new):
                continue
            status = ("new" if not signal(prev) else "resolved" if not signal(new)
                      else "unchanged" if prev == new else "changed")
            row = dict(object=dict(zip(("schema", "kind", "name", "signature"), ident)),
                       role=role, status=status, before=prev, after=new)
            row["fingerprint"] = digest({"scope": scope(before), "transition": row})
            rows.append(row)
    return rows

def apply_exceptions(rows, supplied, today):
    need(type(supplied) is list, "exceptions must be a list")
    accepted = {}
    for ex in supplied:
        keys(ex, "fingerprint reason expires", "exception")
        fp = ex["fingerprint"]
        need(type(fp) is str and len(fp) == 64 and all(c in "0123456789abcdef" for c in fp), "invalid fingerprint")
        need(name(ex["reason"]) and fp not in accepted, "invalid reason or duplicate exception")
        need(type(ex["expires"]) is str, "invalid expiry")
        expiry = dt.date.fromisoformat(ex["expires"])
        need(expiry.isoformat() == ex["expires"], "expiry must use YYYY-MM-DD")
        accepted[fp] = (expiry, ex["reason"])
    for row in rows:
        ex = accepted.get(row["fingerprint"])
        row["exception"] = dict(expires=ex[0].isoformat(), reason=ex[1]) if ex and ex[0] >= today else None
    return sorted(set(accepted) - {r["fingerprint"] for r in rows})

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--exceptions", help="JSON list of exact, expiring fingerprints")
    p.add_argument("--strict", action="store_true", help="fail on unapproved new/changed signals")
    p.add_argument("--all", action="store_true", help="also gate unchanged signals with --strict")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    try:
        before, after = read(args.before), read(args.after)
        rows = compare(before, after)
        stale = apply_exceptions(rows, read(args.exceptions) if args.exceptions else [], dt.datetime.now(dt.timezone.utc).date())
        statuses = ("new", "changed", "unchanged") if args.all else ("new", "changed")
        blocked = [r for r in rows if r["status"] in statuses and r["exception"] is None]
        receipt = dict(format="privilege-receipt-result/1", before_sha256=digest(before),
                       after_sha256=digest(after), blocked=len(blocked),
                       scope=dict(roles=sorted(before["roles"]), schemas=sorted(before["schemas"]), pg_major=before["pg_major"]),
                       findings=rows, unmatched_exceptions=stale,
                       limitation="Effective privilege metadata signals, not proof of data exposure, HTTP reachability or exploitability.")
        if args.json:
            print(json.dumps(receipt, indent=2, ensure_ascii=True, sort_keys=True))
        else:
            print("Lost Teddy | Privilege Change Receipt")
            print(receipt["limitation"])
            for r in rows:
                o = r["object"]
                print(f'{r["status"].upper():9} {r["role"]}: {o["schema"]}.{o["name"]} ({o["kind"]} {o["signature"]})' +
                      (" [approved exception]" if r["exception"] else ""))
                for side in ("before", "after"):
                    s = r[side]
                    print(f'  {side}: ' + ("object absent" if s is None else
                        f'owner={s["owner"]}; owner-context={s["privileged"]}; schema usage={s["schema_usage"]}; object access={s["object_access"]}; path={s["search_path_status"]}'))
                if r["status"] == "new":
                    print("  Why: this role now has effective access to an owner-context object in the supplied metadata.")
                elif r["status"] == "changed":
                    print("  Why: a previously reachable owner-context object has changed security metadata.")
                elif r["status"] == "resolved":
                    print("  Why: the previously recorded owner-context reachability signal is no longer present.")
                else:
                    print("  Why: the previously recorded signal has not changed.")
                print("  fingerprint: " + r["fingerprint"])
            print(f'{len(blocked)} unapproved gated signal(s); {len(stale)} unmatched exception(s).')
        return 1 if args.strict and blocked else 0
    except (Invalid, ValueError, TypeError, OSError) as e:
        print(f"Invalid input; no receipt issued: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
