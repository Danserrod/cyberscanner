"""Ejecuta una batería Go compilada y conserva el resultado de cada tanda."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
from secrets import SystemRandom
import subprocess
import sys
from time import monotonic


TEST_RESULT = re.compile(r"^( *)--- (PASS|FAIL|SKIP): (Test\w+(?:/\S+)*)\s")
TEST_STARTED = re.compile(r"^=== (?:RUN|PAUSE|CONT)\s+(Test\S+)\s*$")

TEST_AT_TIMEOUT = re.compile(r"^\s+(Test\w+(?:/\S+)*) \([^\r\n]+\)\s*$")

def summarize(log):
    passed = 0
    failed, skipped = {}, {}
    unfinished, reported = {}, {}
    timed_out = False
    reading_timeout = False
    with log.open(encoding="utf-8", errors="replace") as contents:
        for line in contents:
            if line.startswith("panic: test timed out after "):
                timed_out = True
            if timed_out and line.strip() == "running tests:":
                reading_timeout = True
                continue
            if reading_timeout:
                if active := TEST_AT_TIMEOUT.match(line):
                    reported[active[1]] = None
                    continue
                reading_timeout = False
            if progress := TEST_STARTED.match(line):
                unfinished[progress[1]] = None
                continue
            if outcome := TEST_RESULT.match(line):
                indent, status, name = outcome.groups()
                unfinished.pop(name, None)
                if status == "FAIL":
                    failed[name] = None
                elif status == "SKIP":
                    skipped[name] = None
                elif not indent and "/" not in name:
                    passed += 1
    return passed, list(failed), list(skipped), list(reported or unfinished), timed_out


def run_round(binary, directory, number, seed, timeout, expected):
    log = directory / f"tanda-{number:02}.log"
    started = monotonic()
    with log.open("xb") as output:
        try:
            completed = subprocess.run(
                [binary, "-test.v", f"-test.shuffle={seed}", f"-test.timeout={timeout}s"],
                stdout=output, stderr=subprocess.STDOUT, timeout=timeout + 8,
            )
            code = completed.returncode
        except subprocess.TimeoutExpired:
            output.write(b"\nLa tanda supero el plazo de ejecucion.\n")
            code = 124
        except OSError as error:
            output.write((str(error) + "\n").encode("utf-8"))
            code = 125

    passed, failed, skipped, unfinished, go_timed_out = summarize(log)
    matched = passed > 0 and (expected is None or passed == expected)
    print(f"Tanda {number} · semilla {seed} · {passed} pruebas aprobadas", file=sys.stderr, flush=True)
    return {"tanda": number, "semilla": seed, "registro": log.name, "estado": code,
            "aprobadas": passed, "fallidas": failed, "omitidas": skipped,
            "sin_finalizar": unfinished if code != 0 else [], "tiempo_agotado": code == 124 or go_timed_out,
            "duracion_segundos": round(monotonic() - started, 3), "recuento_correcto": matched}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="binario de pruebas generado con go test -c")
    parser.add_argument("output", type=Path, help="carpeta nueva para los registros")
    parser.add_argument("--runs", type=int, help="número de tandas aleatorias")
    parser.add_argument("--seed", action="append", type=int, help="semilla reproducible, admite varias")
    parser.add_argument("--expected", type=int, help="número esperado de pruebas principales por tanda")
    parser.add_argument("--timeout", type=int, default=45, help="segundos máximos por tanda")
    args = parser.parse_args()
    rounds = args.runs if args.runs is not None else len(args.seed or []) or 1
    if rounds < 1 or rounds > 20 or (args.seed and len(args.seed) != rounds):
        parser.error("Indica entre 1 y 20 tandas y una semilla por tanda si usas --seed.")
    if args.timeout < 1 or (args.expected is not None and args.expected < 1):
        parser.error("El plazo y el recuento esperado deben ser enteros positivos.")

    binary = args.binary.resolve()
    directory = args.output.resolve()
    try:
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        directory.mkdir(parents=True)
        random = SystemRandom()
        seeds = args.seed or random.sample(range(1, 2**31), rounds)
        results = [run_round(binary, directory, number, seed, args.timeout, args.expected)
                   for number, seed in enumerate(seeds, 1)]
        successful = all(row["estado"] == 0 and not row["fallidas"] and row["recuento_correcto"] for row in results)
        document = {"schema_version": 1, "resultado": "PASS" if successful else "FAIL",
                    "fecha_utc": datetime.now(timezone.utc).isoformat(), "sistema": platform.platform(),
                    "sha256_binario": digest, "tandas": results}
        gomaxprocs = os.environ.get("GOMAXPROCS", "")
        if re.fullmatch(r"[1-9][0-9]{0,4}", gomaxprocs):
            document["gomaxprocs"] = int(gomaxprocs)
        pending = directory / "resultado.pendiente"
        pending.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        pending.replace(directory / "resultado.json")
    except (OSError, OverflowError) as error:
        print(f"No se pudo guardar la validación. {error}", file=sys.stderr)
        return 1
    print(directory)
    return 0 if successful else 1


if __name__ == "__main__":
    raise SystemExit(main())
