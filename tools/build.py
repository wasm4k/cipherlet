#!/usr/bin/env python3
"""Build into an explicitly selected scratch directory and audit final modules."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
# Explicitly enabled extensions. Validate the final binary against the same
# feature policy so compiler defaults cannot raise the compatibility floor.
FEATURES = {
    "bulk-memory": "bulk-memory",
    "multivalue": "multivalue",
    "mutable-globals": "mutable-globals",
    "nontrapping-fptoint": "nontrapping-float-to-int",
    "reference-types": "reference-types",
    "sign-ext": "sign-ext",
    "simd128": "simd",
}
VALIDATOR_FEATURES = {
    "bulk-memory": "bulk-memory",
    "multivalue": "multi-value",
    "mutable-globals": "mutable-globals",
    "nontrapping-fptoint": "saturating-float-to-int",
    "reference-types": "reference-types",
    "sign-ext": "sign-extension",
    "simd128": "simd",
}


def run(*args):
    result = subprocess.run(args, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result.stdout


def memory_pages(name):
    # New modules default to one page. AES modules also share GCM's GHASH page.
    if name in {"ghash", "aes-gcm", "aes-gcm-simd"}:
        return 2, 2
    return 1, 2 if name in {"aes", "inverse", "ctr", "ctr-simd", "inverse-simd"} else 1


def audit(path, simd=False, features=()):
    data = path.read_bytes()
    if len(data) > 4096:
        raise RuntimeError(f"{path.name}: {len(data)} bytes exceeds 4096")
    wat = run(os.environ.get("WASM2WAT", "wasm2wat"), str(path))
    path.with_suffix(".wat").write_text(wat)
    for pattern in [r"\(start\b", r"\bmemory\.grow\b", r"\bglobal\.(get|set)\b",
                    r"\(global\b", r"\(table\b", r"\bcall_indirect\b", r"__stack_pointer", r"_initialize", r"_start",
                    r"malloc|memcpy|memset|__wasm_call_ctors"]:
        if re.search(pattern, wat):
            raise RuntimeError(f"{path.name}: forbidden structure: {pattern}")
    imports = [s.strip() for s in wat.splitlines() if "(import " in s]
    if len(imports) != 1 or '(import "e" "m" (memory ' not in imports[0]:
        raise RuntimeError(f"{path.name}: expected only shared memory import, got {imports}")
    if '(export "memory" (memory 0))' not in wat:
        raise RuntimeError(f"{path.name}: missing re-export of the imported memory")
    limits = re.search(r'\(memory\s+(?:\(;\d+;\)\s+)?(\d+)\s+(\d+)\)', imports[0])
    expected = memory_pages(path.stem)
    if not limits or tuple(map(int, limits.groups())) != expected:
        raise RuntimeError(f"{path.name}: unexpected imported memory limits: {imports[0]}")
    if re.search(r"\(data .*\(i32.const (?!0\))", wat):
        raise RuntimeError(f"{path.name}: unexpected data prefix")
    uses_simd = bool(re.search(r"\bv128\b|\b[if]\d+x\d+\.", wat))
    if uses_simd != simd:
        raise RuntimeError(f"{path.name}: expected {'SIMD instructions' if simd else 'scalar fallback'}")
    run(os.environ.get("WASM_VALIDATE", "wasm-validate"),
        *("--disable-" + flag for feature, flag in VALIDATOR_FEATURES.items() if feature not in features),
        str(path))
    offsets = list(map(int, re.findall(r"\(data .*?\(i32.const (\d+)\)", wat)))
    return {"bytes": len(data), "stack": 0, "functionImports": 0, "start": False, "simd": uses_simd,
            "memoryMinPages": expected[0], "memoryMaxPages": expected[1], "dataOffsets": offsets,
            "allowedExtensions": list(features)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.environ.get("CRYPTO4K_BUILD_DIR"))
    parser.add_argument("--opt", default="-O3", choices=["-O3", "-Os", "-Oz"])
    parser.add_argument("--audit-only", action="store_true",
                        help="audit existing final binaries without rebuilding")
    parser.add_argument("--features", default="", metavar="LIST",
                        help="comma-separated extensions to enable: " + ", ".join(FEATURES))
    args = parser.parse_args()
    features = sorted(set(filter(None, args.features.split(","))))
    unknown = set(features) - FEATURES.keys()
    if unknown:
        parser.error("unknown Wasm features: " + ", ".join(sorted(unknown)))
    if not args.out:
        parser.error("set CRYPTO4K_BUILD_DIR to a RAM disk build directory")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    env_tmp = out / "tmp"
    env_tmp.mkdir(exist_ok=True)
    os.environ["TMPDIR"] = str(env_tmp)
    report = {}
    names = ["aes", "inverse", "ctr", "ghash", "aes-ctr", "aes-gcm", "aes-inverse",
             "aes-xts-forward", "aes-xts-decrypt", "chacha", "salsa"]
    if "simd128" in features:
        names.extend(["ctr-simd", "aes-ctr-simd", "aes-gcm-simd", "forward-simd",
                      "inverse-simd", "chacha-simd", "salsa-simd"])
    for name in names:
        simd = name.endswith("-simd")
        min_pages, max_pages = memory_pages(name)
        module_features = [feature for feature in features if feature != "simd128" or simd]
        raw, final = out / (name + ".raw.wasm"), out / (name + ".wasm")
        if args.audit_only:
            report[name] = audit(final, simd=simd, features=module_features)
            print(f"{name}: {report[name]['bytes']} / 4096 bytes; structural audit passed")
            continue
        clang = os.environ.get("CLANG", "clang")
        if name == "aes-ctr-simd":
            common = ["--target=wasm32-unknown-unknown", "-msimd128", "-std=c11", "-ffreestanding",
                      "-nostdlib", "-fno-builtin", "-fno-stack-protector", "-fno-delete-null-pointer-checks",
                      "-fno-strict-aliasing", "-fvisibility=hidden", "-fno-vectorize", "-fno-slp-vectorize",
                      *([] if "sign-ext" in features else ["-mno-sign-ext"]),
                      "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "wasm")]
            core_object, key_object = out / "aes-ctr-simd-core.o", out / "aes-ctr-simd-key.o"
            run(clang, *common, args.opt, "-c", str(ROOT / "wasm" / "aes-ctr-simd.c"), "-o", str(core_object))
            # Keep the tiny key-plane setup compact while retaining the O3 hot loop.
            run(clang, *common, "-Oz", "-c", str(ROOT / "wasm" / "aes-ctr-simd-key.c"), "-o", str(key_object))
            run(clang, "--target=wasm32-unknown-unknown", "-nostdlib", "-Wl,--no-entry",
                "-Xlinker", "--import-memory=e,m", "-Wl,--export-memory", "-Wl,-z,stack-size=0",
                "-Wl,--stack-first", "-Wl,--global-base=0",
                "-Wl,--initial-memory=" + str(min_pages * 65536),
                "-Wl,--max-memory=" + str(max_pages * 65536), "-Wl,--strip-all",
                str(core_object), str(key_object), "-o", str(raw))
        else:
            source = {"aes-xts-forward": "aes-xts.c", "aes-xts-decrypt": "aes-xts.c"}.get(name, name + ".c")
            compiler_opt = args.opt
            run(clang, "--target=wasm32-unknown-unknown", compiler_opt,
                *("-m" + feature for feature in module_features),
                *(["-DXTS_DECRYPT"] if name == "aes-xts-decrypt" else []),
                *([] if simd else ["-mno-simd128"]),
                *([] if "sign-ext" in features else ["-mno-sign-ext"]),
                "-std=c11", "-ffreestanding", "-nostdlib", "-fno-builtin", "-fno-stack-protector",
                "-fno-delete-null-pointer-checks", "-fno-strict-aliasing", "-fvisibility=hidden",
                "-fno-vectorize", "-fno-slp-vectorize", "-Wall", "-Wextra", "-Werror",
                "-Wl,--no-entry", "-Xlinker", "--import-memory=e,m", "-Wl,--export-memory", "-Wl,-z,stack-size=0",
                "-Wl,--stack-first", "-Wl,--global-base=0",
                "-Wl,--initial-memory=" + str(min_pages * 65536),
                "-Wl,--max-memory=" + str(max_pages * 65536),
                "-Wl,--strip-all", str(ROOT / "wasm" / source), "-o", str(raw))
        # Check before optimization too: constant folding must not hide a stack spill.
        raw_wat = run(os.environ.get("WASM2WAT", "wasm2wat"), str(raw))
        if re.search(r"\bglobal\.(get|set)\b", raw_wat):
            raise RuntimeError(f"{name}: raw compiler output accesses a global/stack pointer")
        # Keep repeated SIMD constants in locals. O3 duplicates them in these
        # AES modules without improving measured native loops. Size-optimize
        # fused AES-GCM and SIMD modules so their exports fit in 4 KiB.
        if name in {"aes-gcm", "ctr-simd", "aes-ctr-simd", "aes-gcm-simd", "forward-simd",
                    "inverse-simd", "chacha-simd"}:
            binaryen_opt = "-Os"
        else:
            binaryen_opt = "-O3"
        run(os.environ.get("WASM_OPT", "wasm-opt"), str(raw),
            *("--enable-" + FEATURES[feature] for feature in module_features),
            binaryen_opt, "--strip-debug",
            "--strip-producers", "--vacuum", "-o", str(final))
        report[name] = audit(final, simd=simd, features=module_features)
        print(f"{name}: {report[name]['bytes']} / 4096 bytes; structural audit passed")
    (out / "sizes.json").write_text(json.dumps(report, indent=2) + "\n")
    if args.audit_only:
        return
    (out / "toolchain.json").write_text(json.dumps({
        "enabledFeatures": features,
        "clang": run(os.environ.get("CLANG", "clang"), "--version").splitlines()[0],
        "binaryen": run(os.environ.get("WASM_OPT", "wasm-opt"), "--version").strip(),
        "wabt": run(os.environ.get("WASM2WAT", "wasm2wat"), "--version").strip(),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
