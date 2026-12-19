#!/usr/bin/env python3
"""Local publication check. Never print matched data. Exit 1 for review, 2 for usage."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

def git(*args):
    return subprocess.check_output(["git", *args])

rules = {
    "private address": r"(?i)\b[\w.+-]+@(?!(?:[\w.-]*noreply\.github\.com|example\.(?:org|com|net)|localhost)\b)[\w.-]+\.[a-z]{2,}",
    "personal path": r"/(?:Users|home)/(?!example/|user/|runner/)[\w.-]+/",
    "deployment host": r"(?i)(?<![\d.])(?!(?:127\.|0\.0\.0\.0|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|100\.64\.0\.0/10))\d{1,3}(?:\.\d{1,3}){3}\b|[\w.-]+\.(?:nip\.io|sslip\.io|run\.app|appspot\.com)\b",
    "board path": r"/b/b(?!0000000000\b)[0-9a-f]{8,}\b",
    "cloud identifier": r"[\d]{8,}-[0-9a-z]+\.apps\.googleusercontent\.com|(?:--project[= ]|gs://)(?!example-)[a-z][a-z0-9.-]{5,}",
    "credential-shaped text": r"\bab_[a-z0-9]{6,}_[\w-]{25,}|\bsb_sealed_[a-f0-9]{12,}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|AIza[\w-]{35}|gh[pousr]_\w{30,}|(?:postgres(?:ql)?|mysql|redis)://[^:\s<>]+:[^@\s<>]+@",
}
def findings(raw):
    if b"\0" in raw:
        yield "binary requires manual inspection", 0
        return
    text=raw.decode("utf-8", errors="replace")
    for name,pattern in rules.items():
        match=re.search(pattern,text)
        if match:
            yield name, text.count("\n",0,match.start())+1

def objects(history):
    if history:
        for line in git("rev-list","--objects","--all").decode().splitlines():
            oid,_,path=line.partition(" ")
            kind=git("cat-file","-t",oid).strip()
            if kind in (b"commit",b"blob",b"tag"):
                yield oid[:10],git("cat-file","-p",oid)
    else:
        for raw in git("ls-files","-z").split(b"\0"):
            if not raw:
                continue
            p=Path(raw.decode())
            if p.is_symlink():
                yield str(p), b"\0"
            elif p.is_file():
                yield str(p),p.read_bytes()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history",action="store_true",help="inspect all locally reachable Git objects, including commit metadata")
    args=parser.parse_args()
    if git("rev-parse","--show-prefix").strip():
        parser.error("run from repository root")
    if args.history and git("rev-parse","--is-shallow-repository").strip()==b"true":
        parser.error("a shallow checkout cannot cover history")
    count=flags=0
    for source,data in objects(args.history):
        count+=1
        for kind,line in findings(data):
            flags+=1
            print(f"{source}:{line}  {kind}")
    print(f"Checked {count} items. {flags} categories flagged for review.")
    return int(flags>0)
if __name__=="__main__":
    sys.exit(main())
