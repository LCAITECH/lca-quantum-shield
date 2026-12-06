"""Escaneo desde la terminal.

    python -m quantum_shield.cli ejemplo.com [--json] [--address=IP] [--ssh-port=N]
"""

from __future__ import annotations

import asyncio
import json
import sys

from .engine import ScanError, run_scan

ICONS = {"critical": "[CRITICO]", "high": "[ALTO]   ", "medium": "[MEDIO]  ", "low": "[BAJO]   ", "ok": "[OK]     "}


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print("Uso: python -m quantum_shield.cli <dominio> [--json]")
        return 2
    opts = dict(a[2:].split("=", 1) for a in sys.argv[1:] if a.startswith("--") and "=" in a)
    try:
        result = asyncio.run(
            run_scan(args[0], address=opts.get("address"), ssh_port=int(opts.get("ssh-port", 22)))
        )
    except ScanError as exc:
        print(f"Error: {exc}")
        return 1
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    s = result["score"]
    print(f"\n  {result['target']['host']}  ->  {s['total']}/100  ({s['grade']} - {s['label']})\n")
    for c in s["categories"]:
        val = f"{c['score']}/{c['max']}" if c["applicable"] else "n/a"
        print(f"  {c['name']:<36} {val}")
    print()
    for f in result["findings"]:
        print(f"  {ICONS[f['severity']]} {f['title']}")
    print(f"\n  ({result['duration_ms']} ms)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
