"""Dependency intake check for the model weights (proposal section 3). Run before the model server starts.

    python scripts/check_bom.py                       # verify the weights against bom.yaml, exit 1 on any problem
    python scripts/check_bom.py --ollama-dir /models  # where the Ollama model store is (default: $OLLAMA_MODELS or ~/.ollama/models)
    python scripts/check_bom.py --model qwen2.5:7b    # check one model of bom.yaml only
    python scripts/check_bom.py --record-ollama qwen2.5:14b         # print the `digest:` and `files:` lines to paste into bom.yaml
    python scripts/check_bom.py --models-dir /srv/models            # folder models (safetensors), see below
    python scripts/check_bom.py --record Qwen2.5-14B-Instruct-AWQ   # print the `files:` block for a folder model

The container runs this check for the model it is about to serve every time it starts
(scripts/container_start.py) and does not start the model server if it fails.

A model served by Ollama (`store: ollama` in bom.yaml) lives in the Ollama model store as
content-addressed files, `blobs/sha256-<digest>`, listed by a manifest. Checked:
  * `digest` is a real SHA-256 (the model id that `ollama list` shows), not a placeholder
  * `files` is not empty, and every listed blob exists with the recorded SHA-256 (the bytes are hashed again)
  * a manifest for the tag is present and it is the recorded one
  * no manifest for the tag points at a blob that is not recorded (nothing unrecorded gets loaded)

A folder model (no `store`) lives in <models-dir>/<name>/ . Checked:
  * `revision` is a real commit hash, not a placeholder
  * `files` is not empty, and every listed file exists with the recorded SHA-256
  * no file in the model folder is missing from the list
  * no pickle-format file is present (.bin .pt .pth .pkl .ckpt): safetensors only
  * config.json does not ask for remote code (`auto_map`), so trust_remote_code can stay False

It fails closed: an unfilled BOM is an error, not a warning.
Model weights never go in the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PICKLE_SUFFIXES = {".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt"}
_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# An Ollama model name: [namespace/]model:tag, plain characters only (it becomes part of a path).
_OLLAMA_NAME_RE = re.compile(r"^(?:([a-z0-9][a-z0-9._-]*)/)?([a-z0-9][a-z0-9._-]*):([A-Za-z0-9][A-Za-z0-9._-]*)$")


def default_ollama_dir() -> Path:
    return Path(os.environ.get("OLLAMA_MODELS") or Path.home() / ".ollama" / "models")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files_in(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file() and ".git" not in p.parts and ".cache" not in p.parts)


def check_model(model: dict, models_dir: Path) -> list[str]:
    """Return the list of problems for one bom.yaml model entry (empty = clean)."""
    name = str(model.get("name", "?"))
    problems: list[str] = []
    if not _REVISION_RE.match(str(model.get("revision", ""))):
        problems.append(f"{name}: revision is not a 40-character commit hash")
    recorded = {str(f["path"]): str(f["sha256"]).lower() for f in (model.get("files") or [])}
    if not recorded:
        problems.append(f"{name}: no files recorded")
    folder = models_dir / name
    if not folder.is_dir():
        return problems + [f"{name}: folder {folder} does not exist"]
    present = {p.relative_to(folder).as_posix(): p for p in _files_in(folder)}
    for rel, digest in recorded.items():
        if rel not in present:
            problems.append(f"{name}: {rel} is recorded but missing")
        elif sha256_file(present[rel]) != digest:
            problems.append(f"{name}: {rel} does not match its recorded SHA-256")
    for rel, path in present.items():
        if rel not in recorded:
            problems.append(f"{name}: {rel} is present but not recorded")
        if path.suffix.lower() in PICKLE_SUFFIXES:
            problems.append(f"{name}: {rel} is a pickle-format file (safetensors only)")
    config = folder / "config.json"
    if config.exists():
        try:
            if "auto_map" in json.loads(config.read_text(encoding="utf-8")):
                problems.append(f"{name}: config.json has auto_map (would need trust_remote_code)")
        except (ValueError, UnicodeDecodeError):
            problems.append(f"{name}: config.json is not valid JSON")
    return problems


def _ollama_manifests(name: str, store: Path) -> list[Path]:
    """Every manifest file the store holds for this tag. Ollama versions keep them under
    different folders (manifests/<registry>/..., manifests-v2/<registry>/...), so all are read."""
    m = _OLLAMA_NAME_RE.match(name)
    if not m:
        return []
    namespace, model, tag = m.group(1) or "library", m.group(2), m.group(3)
    return sorted(p for p in store.glob(f"manifests*/*/{namespace}/{model}/{tag}") if p.is_file())


def _manifest_digests(path: Path) -> set[str] | None:
    """The blob digests a manifest points at (config and layers), or None if it cannot be read."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        entries = [doc["config"], *doc["layers"]]
        return {str(e["digest"]).removeprefix("sha256:").lower() for e in entries}
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, OSError):
        return None


def check_ollama_model(model: dict, store: Path) -> list[str]:
    """Problems for one `store: ollama` entry (empty = clean). Every recorded blob is hashed again."""
    name = str(model.get("name", "?"))
    problems: list[str] = []
    if not _OLLAMA_NAME_RE.match(name):
        return [f"{name}: not an Ollama model name (model:tag)"]
    digest = str(model.get("digest", "")).lower()
    if not _SHA256_RE.match(digest):
        problems.append(f"{name}: digest is not a 64-character SHA-256")
    recorded = {str(f["path"]): str(f["sha256"]).lower() for f in (model.get("files") or [])}
    if not recorded:
        problems.append(f"{name}: no files recorded")
    if not store.is_dir():
        return problems + [f"{name}: model store {store} does not exist"]
    for rel, sha in recorded.items():
        if rel != f"blobs/sha256-{sha}":
            problems.append(f"{name}: {rel} is not named after its recorded SHA-256")
            continue
        blob = store / "blobs" / f"sha256-{sha}"
        if not blob.is_file():
            problems.append(f"{name}: {rel} is recorded but missing")
        elif sha256_file(blob) != sha:
            problems.append(f"{name}: {rel} does not match its recorded SHA-256")
    manifests = _ollama_manifests(name, store)
    if not manifests:
        return problems + [f"{name}: no manifest for this tag in {store}"]
    known = set(recorded.values())
    is_recorded_model = False
    for path in manifests:
        rel = path.relative_to(store).as_posix()
        listed = _manifest_digests(path)
        if listed is None:
            problems.append(f"{name}: manifest {rel} cannot be read")
            continue
        # Newer Ollama versions list the registry manifest itself as one more entry; it is the model id, not a weight file.
        for extra in sorted(listed - known - {digest}):
            problems.append(f"{name}: manifest {rel} points at blob sha256-{extra}, which is not recorded")
        # The model id is the SHA-256 of the registry manifest. Depending on the Ollama version the
        # stored file is that manifest itself, or a copy that names it as one more entry.
        if digest in listed or sha256_file(path) == digest:
            is_recorded_model = True
    if not is_recorded_model:
        problems.append(f"{name}: the manifest in the store is not the recorded model (digest differs)")
    return problems


def check_bom(bom_path: Path, models_dir: Path, ollama_dir: Path | None = None, only: str | None = None) -> list[str]:
    """Problems for every model in bom.yaml, or for the one named `only` (the model about to be served).
    A model that is not in bom.yaml is a problem: nothing unrecorded gets served."""
    bom = yaml.safe_load(bom_path.read_text(encoding="utf-8")) or {}
    models = bom.get("models") or []
    if not models:
        return ["bom.yaml lists no model"]
    if only is not None:
        models = [m for m in models if str(m.get("name")) == only]
        if not models:
            return [f"{only}: not in bom.yaml"]
    problems: list[str] = []
    for m in models:
        if m.get("store") == "ollama":
            problems += check_ollama_model(m, Path(ollama_dir) if ollama_dir else default_ollama_dir())
        else:
            problems += check_model(m, models_dir)
    return problems


def ollama_models(bom_path: Path) -> dict[str, str]:
    """{model name: digest} for every `store: ollama` entry, for the check against the running server."""
    bom = yaml.safe_load(bom_path.read_text(encoding="utf-8")) or {}
    return {str(m.get("name")): str(m.get("digest", "")).lower()
            for m in (bom.get("models") or []) if m.get("store") == "ollama"}


def record(name: str, models_dir: Path) -> str:
    folder = models_dir / name
    lines = ["    files:"]
    for p in _files_in(folder):
        lines.append(f"      - {{path: {p.relative_to(folder).as_posix()}, sha256: {sha256_file(p)}}}")
    return "\n".join(lines)


def record_ollama(name: str, store: Path) -> str:
    """The `digest:` and `files:` lines for one Ollama tag, read from the store and hashed here."""
    manifests = _ollama_manifests(name, store)
    if not manifests:
        raise SystemExit(f"no manifest for {name} in {store}")
    listed: set[str] = set()
    for path in manifests:
        listed |= _manifest_digests(path) or set()
    file_hashes = {sha256_file(p) for p in manifests}
    # The model id: a manifest file that hashes to an entry the other copy lists, else the file's own hash.
    ids = (file_hashes & listed) or file_hashes
    if len(ids) != 1:
        raise SystemExit(f"cannot tell the model id of {name}: remove it and pull it again")
    model_id = ids.pop()
    lines = [f"    digest: {model_id}", "    files:"]
    for sha in sorted(listed - {model_id}):       # the manifest's own entry is the id, kept by some versions only
        blob = store / "blobs" / f"sha256-{sha}"
        if not blob.is_file() or sha256_file(blob) != sha:
            raise SystemExit(f"blob sha256-{sha} is missing or does not match its name: pull the model again")
        lines.append(f"      - {{path: blobs/sha256-{sha}, sha256: {sha}, bytes: {blob.stat().st_size}}}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bom", default=str(ROOT / "bom.yaml"))
    ap.add_argument("--models-dir", default=str(ROOT / "models"))
    ap.add_argument("--ollama-dir", default=str(default_ollama_dir()), help="the Ollama model store")
    ap.add_argument("--model", metavar="NAME", help="check only this model of bom.yaml (default: all)")
    ap.add_argument("--record", metavar="NAME", help="print the files block for <models-dir>/NAME and exit")
    ap.add_argument("--record-ollama", metavar="TAG", help="print the digest and files lines for an Ollama tag and exit")
    args = ap.parse_args()
    if args.record:
        print(record(args.record, Path(args.models_dir)))
        return 0
    if args.record_ollama:
        print(record_ollama(args.record_ollama, Path(args.ollama_dir)))
        return 0
    problems = check_bom(Path(args.bom), Path(args.models_dir), Path(args.ollama_dir), args.model)
    for p in problems:
        print("BOM CHECK FAILED:", p, file=sys.stderr)
    if not problems:
        print("BOM check passed")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
