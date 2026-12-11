"""Container entry point: check the weights, start the model server, then run the command.

    (no command)                                  keep the model server running; work with `docker compose exec`
    python -m phishgate.cli run /cases/x.eml --llm ollama
    python scripts/evaluate.py --llm ollama

The model is the one named in PHISHGATE_MODEL (default qwen2.5:14b, the measured one). It must be
an entry of bom.yaml. Order, and it stops at the first failure:
  1. scripts/check_bom.py: every weight file of that model is hashed again and compared with bom.yaml
     (proposal section 3: "re-check it every time the container starts").
  2. `ollama serve` is started inside the container, listening on 127.0.0.1 only.
  3. The server is asked which model it holds under that tag; the digest must be the recorded one.
  4. The command runs. With no command the container stays up until the model server stops.

The container has no network interface besides loopback (docker-compose.yml: network_mode none),
so the model server cannot be reached from outside and nothing in here can reach out.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib import request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import check_bom  # noqa: E402
from phishgate.agents.llm_client import default_model  # noqa: E402

SERVER = "http://127.0.0.1:11434"
START_TIMEOUT = 60


def served_digests() -> dict[str, str]:
    """{tag: digest} as the running server reports it."""
    with request.urlopen(f"{SERVER}/api/tags", timeout=10) as resp:
        models = json.loads(resp.read()).get("models") or []
    return {str(m.get("name")): str(m.get("digest", "")).lower() for m in models}


def wait_for_server(server: subprocess.Popen) -> bool:
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if server.poll() is not None:
            return False
        try:
            served_digests()
            return True
        except (OSError, ValueError):
            time.sleep(0.5)
    return False


def digest_problems(recorded: dict[str, str], served: dict[str, str]) -> list[str]:
    """Recorded tags the server does not hold, or holds with another digest."""
    problems = []
    for name, digest in recorded.items():
        if name not in served:
            problems.append(f"{name}: the model server does not list this tag")
        elif served[name] != digest:
            problems.append(f"{name}: the model server reports another digest than bom.yaml")
    return problems


def main(argv: list[str]) -> int:
    bom = ROOT / "bom.yaml"
    store = check_bom.default_ollama_dir()
    model = default_model()
    problems = check_bom.check_bom(bom, ROOT / "models", store, only=model)
    for p in problems:
        print("BOM CHECK FAILED:", p, file=sys.stderr)
    if problems:
        print("The model server was not started.", file=sys.stderr)
        return 1
    print(f"BOM check passed for {model}: weight files match bom.yaml", flush=True)

    env = dict(os.environ, OLLAMA_HOST="127.0.0.1:11434", OLLAMA_NOPRUNE="1")
    server = subprocess.Popen(["ollama", "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_for_server(server):
            print("The model server did not start.", file=sys.stderr)
            return 1
        recorded = {name: digest for name, digest in check_bom.ollama_models(bom).items() if name == model}
        problems = digest_problems(recorded, served_digests())
        for p in problems:
            print("BOM CHECK FAILED:", p, file=sys.stderr)
        if problems:
            return 1
        print(f"Model server ready: {model}, served digest matches bom.yaml", flush=True)
        if argv:
            return subprocess.call(argv)
        return server.wait()
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
