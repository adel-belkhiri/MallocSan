#!/usr/bin/env python3
"""Build E9 prepared patchpoints and verify MallocSan's jump installation."""

import argparse
import json
import os
import re
from pathlib import Path
import statistics
import subprocess
import time


def run(command, *, env=None, cwd=None, timeout=180):
    result = subprocess.run(command, env=env, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{command} returned {result.returncode}\n{result.stderr[-4000:]}")
    return result


def rewrite(args, source, output, match):
    manifest = output.with_suffix(".manifest")
    env = dict(os.environ, MALLOCSAN_E9_MANIFEST=str(manifest))
    plugin = f'plugin("{args.results / "prepare"}")'
    result = run([args.e9tool, "-M", f"({match}) && {plugin}.match()",
                  "-P", f"replace {plugin}.patch()", "-o", output, source], env=env)
    output.with_suffix(".e9.log").write_text(result.stderr)
    if not any(row and not row.startswith("#") for row in manifest.read_text().splitlines()):
        raise RuntimeError("E9 emitted no prepared functions")
    return manifest


def protected_env(args, manifest, stats):
    env = dict(os.environ, LD_PRELOAD=str(args.mallocsan), DW_LOG_LEVEL="1",
               DW_STATS_ENABLED="1", DW_STATS_FILE=str(stats), OMP_NUM_THREADS="1")
    env.pop("DW_PREPARED_CODE", None)
    if manifest:
        env["DW_PREPARED_CODE"] = str(manifest)
    return env


def check_jumps(stats, expected, length="7"):
    rows = [re.split(r"\s{2,}", row.strip()) for row in stats.read_text().splitlines()
            if re.match(r"^\d+\s+0x", row)]
    prepared = [row for row in rows if row[5] == length]
    if len(prepared) != expected or any(row[11] != "1" for row in prepared):
        raise RuntimeError(f"Expected {expected} {length}-byte JUMP sites in {stats}")


def reduced_input(source, output, stride):
    lines = source.read_text().splitlines()
    trips, arc_count = map(int, lines[0].split())
    if len(lines) != trips + arc_count + 1:
        raise ValueError("Unexpected mcf input format")
    ids = range(1, trips + 1, stride)
    selected = {original: index for index, original in enumerate(ids, 1)}
    arcs = []
    for line in lines[trips + 1:]:
        a, b, cost = map(int, line.split())
        if a in selected and b in selected:
            arcs.append(f"{selected[a]} {selected[b]} {cost}")
    output.write_text("\n".join([f"{len(ids)} {len(arcs)}",
                                  *(lines[i] for i in ids), *arcs]) + "\n")



def compare_store(args, source):
    original = args.results / "store"
    run(["gcc", "-O2", "-no-pie", source.parent / "e9patch-padding.c",
         source.parent / "e9patch-padding.s", "-o", original])
    manifest = rewrite(args, original, args.results / "store.prepared",
                       'F.name=="padded_store"')
    variants = [("original", original, None),
                ("unregistered", args.results / "store.prepared", None),
                ("registered", args.results / "store.prepared", manifest)]
    samples = {name: [] for name, _, _ in variants}
    for iteration in range(args.repeats + 1):
        for name, binary, metadata in variants if iteration % 2 else reversed(variants):
            stats = args.results / f"store-{name}.stats"
            env = protected_env(args, metadata, stats)
            env["DW_LOG_LEVEL"] = "0"
            env["DW_STATS_ENABLED"] = str(int(iteration == 0))
            start = time.perf_counter()
            result = run([binary, "200000"], env=env)
            seconds = time.perf_counter() - start
            if result.stdout.strip() != "value=199999":
                raise RuntimeError("Store probe returned an incorrect value")
            if iteration:
                samples[name].append(seconds)
            elif metadata:
                check_jumps(stats, 1)
            elif not any(
                row.endswith("mov qword ptr [rdi], rsi")
                and re.split(r"\s{2,}", row.strip())[11] == "3"
                for row in stats.read_text().splitlines()
            ):
                raise RuntimeError("Original/unregistered store did not emulate")
    report = {name: {"median": statistics.median(values), "seconds": values}
              for name, values in samples.items()}
    (args.results / "store-timing.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)


def compare_mcf(args):
    manifest = rewrite(args, args.mcf, args.results / "mcf.prepared",
                       f"addr=={args.mcf_address}")
    sample = args.results / "reduced.in"
    reduced_input(args.mcf_input, sample, args.mcf_stride)
    native = args.results / "mcf-native"
    native.mkdir(exist_ok=True)
    env = dict(os.environ, OMP_NUM_THREADS="1")
    env.pop("LD_PRELOAD", None)
    run([args.mcf, sample], env=env, cwd=native)
    reference = (native / "mcf.out").read_bytes()
    variants = [("original", args.mcf, None),
                ("prepared", args.results / "mcf.prepared", manifest)]
    samples = {name: [] for name, _, _ in variants}
    # Profile separately, then alternate the order of timed runs.
    for iteration in range(args.repeats + 1):
        for name, binary, metadata in variants if iteration % 2 else reversed(variants):
            folder = args.results / f"mcf-{name}"
            folder.mkdir(exist_ok=True)
            stats = folder / "stats"
            env = protected_env(args, metadata, stats)
            env["DW_LOG_LEVEL"] = "0"
            env["DW_STATS_ENABLED"] = str(int(iteration == 0))
            start = time.perf_counter()
            result = run([binary, sample], env=env, cwd=folder)
            seconds = time.perf_counter() - start
            (folder / "stderr.txt").write_text(result.stderr)
            if (folder / "mcf.out").read_bytes() != reference:
                raise RuntimeError(f"{name} mcf output differs from native")
            if iteration:
                samples[name].append(seconds)
                print(f"mcf {name} {seconds:.4f} s", flush=True)
            else:
                if "total of 0 protected" in stats.read_text():
                    raise RuntimeError("mcf ran with no protected allocations")
                if metadata and not any(
                    "add rcx, qword ptr [rsi]" in row and fields[5] == "7"
                    and fields[11] == "1"
                    for row in stats.read_text().splitlines()
                    if len(fields := re.split(r"\s{2,}", row.strip())) >= 13
                ):
                    raise RuntimeError("Prepared mcf ADD did not use a jump")
    report = {name: {"median": statistics.median(values), "seconds": values}
              for name, values in samples.items()}
    (args.results / "timing.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--e9tool", required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--mallocsan", required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--results", required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--mcf", type=lambda s: Path(s).resolve())
    parser.add_argument("--mcf-input", type=Path)
    parser.add_argument("--mcf-address", type=lambda s: int(s, 0), default=0x5151)
    parser.add_argument("--mcf-stride", type=int, default=32)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if bool(args.mcf) != bool(args.mcf_input) or args.mcf_stride < 1 or args.repeats < 1:
        parser.error("Supply both mcf paths, a positive stride, and at least one repeat")
    source = Path(__file__).resolve().parent
    args.results.mkdir(parents=True, exist_ok=True)
    run(["g++", "-std=c++11", "-O2", "-fPIC", "-shared", source / "prepare.cpp",
         "-I" + str(args.e9tool.parent / "src/e9tool"), "-o", args.results / "prepare.so"])
    flags = args.results / "flags"
    run(["gcc", "-O2", "-fPIE", "-pie", source / "probe.c", source / "probe.s", "-o", flags])
    symbols = {fields[2]: int(fields[0], 16)
               for row in run(["nm", "-n", flags]).stdout.splitlines()
               if len(fields := row.split()) == 3}
    manifest = rewrite(args, flags, args.results / "flags.prepared",
                       f'addr=={symbols["prepared_add_site"]} || addr=={symbols["prepared_store"]}')
    run([args.results / "flags.prepared"])
    for i in range(2):
        stats = args.results / f"flags-{i}.stats"
        result = run([args.results / "flags.prepared"],
                     env=protected_env(args, manifest, stats))
        if result.stdout.strip() != "arithmetic and flags match":
            raise RuntimeError("Arithmetic probe failed")
        check_jumps(stats, 2)
    result = run([args.results / "flags.prepared", "oob"],
                 env=protected_env(args, manifest, args.results / "oob.stats"))
    (args.results / "oob.log").write_text(result.stderr)
    if "Out-of-bounds access detected" not in result.stderr:
        raise RuntimeError("Missing bounds violation report")
    run(["gcc", "-O2", source / "register.c", "-ldl", "-o", args.results / "register"])
    stats = args.results / "register.stats"
    result = run([args.results / "register"], env=protected_env(args, None, stats))
    if result.stdout.strip() != "value=19999":
        raise RuntimeError("Public registration probe failed")
    check_jumps(stats, 1)
    sse = args.results / "sse"
    run(["gcc", "-O2", "-fno-builtin", "-fPIE", "-pie", source / "sse.c",
         source / "sse.s", "-o", sse])
    sse_site = next(int(row.split()[0], 16)
                    for row in run(["nm", "-n", sse]).stdout.splitlines()
                    if row.split()[-1] == "prepared_sse_site")
    sse_store_site = next(int(row.split()[0], 16)
                          for row in run(["nm", "-n", sse]).stdout.splitlines()
                          if row.split()[-1] == "prepared_sse_store_site")
    sse_manifest = rewrite(args, sse, args.results / "sse.prepared",
                           f"addr=={sse_site} || addr=={sse_store_site}")
    native_sse = run([args.results / "sse.prepared"])
    sse_stats = args.results / "sse.stats"
    protected_sse = run([args.results / "sse.prepared"],
                        env=protected_env(args, sse_manifest, sse_stats))
    if native_sse.stdout != protected_sse.stdout:
        raise RuntimeError("MOVSD values or upper lane changed")
    check_jumps(sse_stats, 2, "8")
    print("Passed PIE/ASLR, arithmetic flags, MOVSD lanes, bounds reporting, and public API probes.", flush=True)
    compare_store(args, source)
    if args.mcf:
        compare_mcf(args)


if __name__ == "__main__":
    main()
