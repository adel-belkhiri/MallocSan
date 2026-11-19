#!/usr/bin/env python3
"""Compare two libpatch builds under the same MallocSan runtime on x86-64."""

import argparse
import os
from pathlib import Path
import statistics
import subprocess
import time


def make_probe(directory):
    # Keep unrelated alignment gaps out of short-jump range.
    asm = directory / "pair.s"
    asm.write_text("""
.text
.fill 160,1,0xcc
.globl padded_store
.type padded_store,@function
padded_store:
    mov %rsi,(%rdi)
    ret
.size padded_store,.-padded_store
.fill 16,1,0x90
.globl second_store
.type second_store,@function
second_store:
    mov %rsi,(%rdi)
    ret
.size second_store,.-second_store
.fill 160,1,0xcc
.section .note.GNU-stack,"",@progbits
""")
    exe = directory / "pair"
    subprocess.run(["gcc", "-O2", "-no-pie", "-DSECOND_STORE",
                    Path(__file__).with_name("e9patch-padding.c"), asm, "-o", exe],
                   check=True)
    return [exe, "200000"]


def reduced_input(source, dest):
    lines = source.read_text().splitlines()
    trips, arc_count = map(int, lines[0].split())
    assert len(lines) == 1 + trips + arc_count
    ids = range(1, trips + 1, 32)
    selected = {original: index for index, original in enumerate(ids, 1)}
    arcs = []
    for row in lines[trips + 1:]:
        a, b, cost = map(int, row.split())
        if a in selected and b in selected:
            arcs.append(f"{selected[a]} {selected[b]} {cost}")
    dest.write_text("\n".join([f"{len(ids)} {len(arcs)}",
                               *(lines[i] for i in ids), *arcs]) + "\n")


def compare(args, name, command):
    def run(label, library=None, stats=False):
        directory = args.results / f"{name}-{label}"
        directory.mkdir(exist_ok=True)
        env = dict(os.environ, OMP_NUM_THREADS="1", DW_LOG_LEVEL="0",
                   DW_STATS_ENABLED=str(int(stats)), DW_STATS_FILE=str(directory / "stats"))
        env.pop("LD_PRELOAD", None)
        if library:
            env["LD_PRELOAD"] = str(args.mallocsan)
            env["LD_LIBRARY_PATH"] = os.pathsep.join([str(library.parent),
                                                      env.get("LD_LIBRARY_PATH", "")])
        output_file = directory / "mcf.out"
        if name == "mcf":
            output_file.unlink(missing_ok=True)
        start = time.perf_counter()
        completed = subprocess.run(command, cwd=directory, env=env,
                                   stdout=subprocess.PIPE, check=True)
        elapsed = time.perf_counter() - start
        output = output_file.read_bytes() if name == "mcf" else completed.stdout
        return elapsed, output

    _, reference = run("native")
    if name == "probe" and reference.strip() != b"value=199999":
        raise RuntimeError("Unexpected native store result")
    variants = [("baseline", args.baseline), ("shared", args.shared)]
    samples = {label: [] for label, _ in variants}
    for index in range(args.repeats + 1):
        for label, library in variants if index % 2 else reversed(variants):
            elapsed, output = run(label, library, stats=index == 0)
            if output != reference:
                raise RuntimeError(f"{name} {label} disagrees with native output")
            if index:
                samples[label].append(elapsed)
    for label, times in samples.items():
        print(f"{name} {label}: median {statistics.median(times):.4f} s, samples {times}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("mallocsan", "baseline", "shared", "results"):
        parser.add_argument("--" + option, required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--mcf", type=lambda s: Path(s).resolve())
    parser.add_argument("--input", type=Path, help="Original mcf test input")
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if bool(args.mcf) != bool(args.input) or args.repeats < 1:
        parser.error("Supply both --mcf and --input for mcf, and at least one repeat")
    for library in (args.baseline, args.shared):
        if library.name != "libpatch.so" or not library.is_file():
            parser.error("Pass paths to both libpatch.so files")
    args.results.mkdir(parents=True, exist_ok=True)
    compare(args, "probe", make_probe(args.results))
    if args.mcf:
        sample = args.results / "reduced.in"
        reduced_input(args.input, sample)
        compare(args, "mcf", [args.mcf, sample])
