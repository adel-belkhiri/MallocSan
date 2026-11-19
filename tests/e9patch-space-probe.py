#!/usr/bin/env python3
"""Measure whether code layout lets MallocSan replace emulation with a jump."""

import argparse
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time


def run(argv, *, env=None, cwd=None):
    result = subprocess.run(argv, env=env, cwd=cwd, text=True,
                            capture_output=True, check=True, timeout=60)
    return result.stdout


def strategy(stats_path):
    lines = stats_path.read_text().splitlines()
    row = next(line for line in lines if "mov qword ptr [rdi], rsi" in line)
    match = re.search(r"\s(\d+)\s+mov qword ptr \[rdi\], rsi$", row)
    if match is None:
        raise RuntimeError(f"Cannot parse strategy in {stats_path}")
    return int(match.group(1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mallocsan", type=Path, required=True)
    parser.add_argument("--e9tool", type=Path, required=True)
    parser.add_argument("--iterations", type=int, default=200000)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="e9patch-space-probe-") as name:
        directory = Path(name)
        short = directory / "short"
        nops = directory / "nops"
        long = directory / "long"
        rewritten = directory / "rewritten"
        common = ["gcc", "-O2", "-no-pie", str(source / "e9patch-padding.c"),
                  str(source / "e9patch-padding.s")]
        run([*common, "-o", str(short)])
        run([*common, "-Wa,--defsym,ADD_NOPS=1", "-o", str(nops)])
        run([*common, "-Wa,--defsym,LONG_INSN=1", "-o", str(long)])
        run([str(args.e9tool), "-M", 'F.name=="padded_store"', "-P", "empty",
             "-o", str(rewritten), str(short)], cwd=directory)

        for label, binary in (("short", short), ("nops", nops),
                              ("rewritten", rewritten),
                              ("long", long)):
            stats_path = directory / f"{label}.stats"
            env = os.environ.copy()
            env.update(LD_PRELOAD=str(args.mallocsan), DW_STATS_ENABLED="1",
                       DW_STATS_FILE=str(stats_path), DW_LOG_LEVEL="0")
            output = run([str(binary), "20000"], env=env)
            if output.strip() != "value=19999":
                raise RuntimeError(f"Wrong output for {label}: {output!r}")
            print(f"{label}: strategy={strategy(stats_path)}")

        for label, binary in (("native", short), ("mallocsan_short", short),
                              ("mallocsan_rewritten", rewritten),
                              ("mallocsan_long", long)):
            env = os.environ.copy()
            env.pop("LD_PRELOAD", None)
            env.update(DW_STATS_ENABLED="0", DW_LOG_LEVEL="0")
            if label != "native":
                env["LD_PRELOAD"] = str(args.mallocsan)
            samples = []
            for _ in range(3):
                started = time.monotonic()
                output = run([str(binary), str(args.iterations)], env=env)
                samples.append(time.monotonic() - started)
                if output.strip() != f"value={args.iterations - 1}":
                    raise RuntimeError(f"Wrong output for {label}: {output!r}")
            print(f"{label}: median_seconds={statistics.median(samples):.4f}")


if __name__ == "__main__":
    main()
