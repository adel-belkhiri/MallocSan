#!/usr/bin/env python3
"""Compare baseline, shared padding, and registered E9 code on an LBM binary."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time


def execute(command, env=None, cwd=None):
    result = subprocess.run(command, env=env, cwd=cwd, capture_output=True,
                            text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"{command}: exit {result.returncode}\n{result.stderr[-4000:]}")
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_stats(path):
    # Function names can contain spaces or exceed the printed column width.
    row = re.compile(
        r"^(\d+)\s+(0x[0-9a-f]+)\s+(.+?)\s+(0x[0-9a-f]+)"
        r"\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"
        r"\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$")
    return [match.groups() for line in path.read_text().splitlines()
            if (match := row.match(line))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("lbm", "obstacles", "mallocsan", "baseline-libpatch",
                 "shared-libpatch", "e9tool", "results"):
        parser.add_argument("--" + name, required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--address", type=lambda s: int(s, 0), default=0x27ad)
    parser.add_argument("--steps", type=int, default=10)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.steps < 1 or args.repeats < 1:
        parser.error("Steps and repeats must be positive")
    source = Path(__file__).resolve().parent
    args.results.mkdir(parents=True, exist_ok=True)
    plugin = args.results / "prepare.so"
    execute(["g++", "-std=c++11", "-O2", "-fPIC", "-shared", source / "prepare.cpp",
             "-I" + str(args.e9tool.parent / "src/e9tool"), "-o", plugin])
    dump = args.results / "dump.so"
    include = source.parents[1] / "external/libpatch/include"
    execute(["gcc", "-O2", "-fPIC", "-shared", "-I" + str(include),
             source / "dump.c", "-L" + str(args.shared_libpatch.parent),
             "-lpatch", "-o", dump])
    binary = args.results / "lbm.prepared"
    manifest = args.results / "lbm.manifest"
    plugin_expr = f'plugin("{plugin.with_suffix("")}")'
    result = execute([args.e9tool, "-M", f"addr=={args.address} && {plugin_expr}.match()",
                      "-P", f"replace {plugin_expr}.patch()", "-o", binary, args.lbm],
                     env=dict(os.environ, MALLOCSAN_E9_MANIFEST=str(manifest)))
    (args.results / "e9.log").write_text(result.stderr)
    records = [line for line in manifest.read_text().splitlines() if not line.startswith("#")]
    if len(records) != 1:
        raise RuntimeError("Expected one prepared LBM instruction")

    variants = [
        ("native", args.lbm, None, None),
        ("prepared-native", binary, None, None),
        ("baseline", args.lbm, args.baseline_libpatch, None),
        ("shared", args.lbm, args.shared_libpatch, None),
        ("registered", binary, args.shared_libpatch, manifest),
    ]
    samples = {name: [] for name, _, _, _ in variants}
    profiles = {}
    input_files = {
        name: {"path": str(path), "sha256": digest(path)}
        for name, path in (("lbm", args.lbm), ("obstacles", args.obstacles),
                           ("mallocsan", args.mallocsan),
                           ("baseline_libpatch", args.baseline_libpatch),
                           ("shared_libpatch", args.shared_libpatch))
    }
    reference = None

    def run_variant(variant, profile):
        nonlocal reference
        name, program, library, metadata = variant
        folder = args.results / name
        folder.mkdir(exist_ok=True)
        env = dict(os.environ, OMP_NUM_THREADS="1")
        env.pop("LD_PRELOAD", None)
        env.pop("DW_PREPARED_CODE", None)
        if library:
            env.update(LD_PRELOAD=str(args.mallocsan),
                       LD_LIBRARY_PATH=str(library.parent) + ":" + env.get("LD_LIBRARY_PATH", ""),
                       DW_LOG_LEVEL="0", DW_STATS_ENABLED=str(int(profile)),
                       DW_STATS_FILE=str(folder / "stats"))
            if metadata:
                env["DW_PREPARED_CODE"] = str(metadata)
            if profile:
                env["LD_PRELOAD"] = str(dump) + ":" + env["LD_PRELOAD"]
                env["DW_LIBPATCH_DUMP"] = str(folder / "libpatch.dump")
        (folder / "result.dat").unlink(missing_ok=True)
        started = time.perf_counter()
        result = execute([program, str(args.steps), "result.dat", "2", "0", args.obstacles],
                         env=env, cwd=folder)
        elapsed = time.perf_counter() - started
        (folder / "stdout.txt").write_text(result.stdout)
        (folder / "stderr.txt").write_text(result.stderr)
        actual = digest(folder / "result.dat")
        if reference is None:
            reference = actual
        if actual != reference:
            raise RuntimeError(f"{name} velocity field differs from native execution")
        if profile and library:
            rows = read_stats(folder / "stats")
            if not rows or "total of 0 protected" in (folder / "stats").read_text():
                raise RuntimeError(f"{name} did not protect any accesses")
            strategies = {str(strategy): sum(row[11] == str(strategy) for row in rows)
                          for strategy in range(4)}
            patch_dump = (folder / "libpatch.dump").read_text()
            profiles[name] = {
                "sites": len(rows), "strategies": strategies,
                "hits": sum(int(row[4]) for row in rows),
                "padding_reservations": sum(map(int, re.findall(r"#:used-holes\s+(\d+)", patch_dump))),
                "padding_reserved_bytes": sum(map(int, re.findall(r"#:used-holes-size\s+(\d+)", patch_dump))),
                "patch_algorithms": dict(Counter(re.findall(r"#:algorithm\s+(\S+)", patch_dump))),
            }
            if metadata:
                cells = re.search(r"grid size\s*:\s*(\d+)\s*x\s*(\d+)\s*x\s*(\d+)", result.stdout)
                expected_hits = args.steps
                for dimension in cells.groups():
                    expected_hits *= int(dimension)
                prepared = [row for row in rows if row[12] == "mov eax, dword ptr [r10 + 0x98]"]
                if len(prepared) != 1 or prepared[0][11] != "1" or int(prepared[0][4]) != expected_hits:
                    raise RuntimeError("The registered LBM load did not use a jump for every cell")
                profiles[name]["prepared_hits"] = expected_hits
        return elapsed

    for variant in variants:
        elapsed = run_variant(variant, True)
        print(f"profile {variant[0]} {elapsed:.4f} s", flush=True)
    for repetition in range(args.repeats):
        order = variants if repetition % 2 == 0 else list(reversed(variants))
        for variant in order:
            elapsed = run_variant(variant, False)
            samples[variant[0]].append(elapsed)
            print(f"timed {repetition} {variant[0]} {elapsed:.4f} s", flush=True)
        report = {
            "steps": args.steps, "repeats": args.repeats,
            "prepared_address": hex(args.address), "inputs": input_files,
            "velocity_sha256": reference, "profiles": profiles,
            "timings": {name: {"median": statistics.median(values), "seconds": values}
                        for name, values in samples.items()},
        }
        (args.results / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
