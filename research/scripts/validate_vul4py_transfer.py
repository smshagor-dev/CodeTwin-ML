#!/usr/bin/env python3
"""Validate a transferred, already-prepared Vul4Py lab without downloading."""
from __future__ import annotations
import argparse, csv, json, os, stat, subprocess
from pathlib import Path

PIN = "f80f861012cb7b7cfeca7323be51d33e72eaf8f3"
EXCLUDED = {"CVE-2024-47164", "CVE-2024-4941"}

def run(*args: str, cwd: Path) -> str:
    return subprocess.check_output(args, cwd=cwd, text=True, stderr=subprocess.STDOUT).strip()

def validate(root: Path, expected_pin: str = PIN) -> dict:
    assert run("git", "rev-parse", "HEAD", cwd=root) == expected_pin
    summary = root / "workspaces" / "prepare_summary.tsv"
    with summary.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert len(rows) == 100
    assert sum(r["status"] == "OK" for r in rows) == 98
    assert {r["vuln_id"] for r in rows if r["status"] == "ERROR"} == EXCLUDED
    ok_ids = {r["vuln_id"] for r in rows if r["status"] == "OK"}
    metas = list((root / "workspaces").glob("*/meta.json"))
    assert len(metas) == 98
    seen = set()
    symlink_cases = set()
    for path in metas:
        data = json.loads(path.read_text(encoding="utf-8"))
        case = data["cve_id"]
        assert case in ok_ids and case not in seen
        seen.add(case)
        assert data["vulnerable_ref"] == data["versions"]["vulnerable"]["git_ref"]
        assert data["fixed_ref"] == data["versions"]["fixed"]["git_ref"] == data["fix_commit"]
        for ref in (data["vulnerable_ref"], data["fixed_ref"]):
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)
        case_root = path.parent
        for name, ref in (("vulnerable", data["vulnerable_ref"]), ("fixed", data["fixed_ref"])):
            tree = case_root / name
            assert tree.is_dir() and not tree.is_symlink()
            assert run("git", "rev-parse", "HEAD", cwd=tree) == ref
            assert run("git", "status", "--porcelain", cwd=tree) == ""
            entries = run("git", "ls-files", "-s", cwd=tree).splitlines()
            tracked_links = [e.split("\t", 1)[1] for e in entries if e.startswith("120000 ")]
            for rel in tracked_links:
                # Windows checkouts with core.symlinks=false materialize the
                # link target as a regular file; Linux validation must require
                # the actual symlink after transfer/recheckout.
                if os.name != "nt":
                    assert (tree / rel).is_symlink()
            if tracked_links:
                symlink_cases.add(case)
            for item in tree.rglob("*"):
                # Preserve upstream symlinks; never rewrite them during transfer.
                if item.is_file():
                    assert item.is_symlink() or stat.S_ISREG(item.stat().st_mode)
    assert seen == ok_ids
    return {"catalog": 100, "successful": len(seen), "excluded": sorted(EXCLUDED),
            "symlink_cases": sorted(symlink_cases), "upstream_commit": expected_pin}

def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--vul4py", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(validate(a.vul4py.resolve()), sort_keys=True))

if __name__ == "__main__":
    main()
