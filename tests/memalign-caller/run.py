#!/usr/bin/env python3
"""Check that memalign follows the allocation caller policy."""
import argparse
import os
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--mallocsan", required=True, type=lambda s: Path(s).resolve())
parser.add_argument("--before-mallocsan", type=lambda s: Path(s).resolve())
parser.add_argument("--results", required=True, type=lambda s: Path(s).resolve())
args = parser.parse_args()
args.results.mkdir(parents=True, exist_ok=True)
source = Path(__file__).resolve().parent
subprocess.run(["gcc", "-O2", "-fno-builtin", "-fPIC", "-shared",
                source / "library.c", "-o", args.results / "libcaller.so"], check=True)
subprocess.run(["gcc", "-O2", "-fno-builtin", source / "main.c",
                "-L" + str(args.results), "-lcaller", "-Wl,-rpath,$ORIGIN",
                "-o", args.results / "probe"], check=True)
variants = [("after", args.mallocsan, 1)]
if args.before_mallocsan:
    variants.insert(0, ("before", args.before_mallocsan, 2))
for name, library, expected in variants:
    stats = args.results / f"{name}.stats"
    env = dict(os.environ, LD_PRELOAD=str(library), DW_LOG_LEVEL="0",
               DW_STATS_ENABLED="1", DW_STATS_FILE=str(stats))
    env.pop("DW_PREPARED_CODE", None)
    result = subprocess.run([args.results / "probe"], env=env, capture_output=True,
                            text=True, check=True, timeout=20)
    assert result.stdout.strip() == "memalign callers checked"
    counts = re.search(r"total of (\d+) protected malloc on (\d+) candidates",
                       stats.read_text())
    assert counts and tuple(map(int, counts.groups())) == (expected, expected)
    print(f"{name}: {expected} protected allocations, as expected")
