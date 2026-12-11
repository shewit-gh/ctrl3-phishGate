"""The scripts: BOM check fails closed, the corpus generator is reproducible, the evaluation and
the sycophancy test run."""
import csv
import hashlib
import importlib.util
import subprocess
import sys
from pathlib import Path

from phishgate.agents import StubLLM

ROOT = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_model(tmp_path, files):
    folder = tmp_path / "models" / "tiny"
    folder.mkdir(parents=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return folder


def _bom(tmp_path, folder, revision="a" * 40):
    lines = ["models:", "  - name: tiny", f"    revision: {revision}", "    files:"]
    lines += [f"      - {{path: {p.name}, sha256: {hashlib.sha256(p.read_bytes()).hexdigest()}}}"
              for p in sorted(folder.iterdir())]
    path = tmp_path / "bom.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_bom_check_passes_then_fails_on_any_change(tmp_path):
    bom = _load("check_bom")
    folder = _make_model(tmp_path, {"model.safetensors": b"weights", "config.json": b'{"model_type": "x"}'})
    path = _bom(tmp_path, folder)
    assert bom.check_bom(path, tmp_path / "models") == []

    (folder / "model.safetensors").write_bytes(b"weights tampered")
    assert any("does not match" in p for p in bom.check_bom(path, tmp_path / "models"))
    (folder / "model.safetensors").write_bytes(b"weights")

    (folder / "extra.bin").write_bytes(b"pickle")
    problems = bom.check_bom(path, tmp_path / "models")
    assert any("not recorded" in p for p in problems) and any("pickle-format" in p for p in problems)
    (folder / "extra.bin").unlink()

    (folder / "config.json").write_bytes(b'{"auto_map": {"AutoModel": "x.Y"}}')
    assert any("auto_map" in p for p in bom.check_bom(_bom(tmp_path, folder), tmp_path / "models"))


def test_unfilled_bom_fails_closed(tmp_path):
    bom = _load("check_bom")
    # the repository's own BOM against a machine that holds no weights
    problems = bom.check_bom(ROOT / "bom.yaml", tmp_path / "models", tmp_path / "no_store")
    assert problems and not any("passed" in p for p in problems)
    folder = _make_model(tmp_path, {"model.safetensors": b"w"})
    assert any("revision" in p for p in bom.check_bom(_bom(tmp_path, folder, revision="TBD"), tmp_path / "models"))


def _ollama_store(tmp_path, blobs: dict[str, bytes]):
    """A tiny Ollama model store for tiny:1b: blobs named after their SHA-256, and a manifest that lists them."""
    import json
    store = tmp_path / "ollama"
    (store / "blobs").mkdir(parents=True)
    digests = {}
    for role, data in blobs.items():
        digests[role] = hashlib.sha256(data).hexdigest()
        (store / "blobs" / f"sha256-{digests[role]}").write_bytes(data)
    manifest = json.dumps({"config": {"digest": f"sha256:{digests['config']}"},
                           "layers": [{"digest": f"sha256:{d}"} for r, d in digests.items() if r != "config"]})
    path = store / "manifests" / "registry.ollama.ai" / "library" / "tiny" / "1b"
    path.parent.mkdir(parents=True)
    path.write_text(manifest, encoding="utf-8")
    return store, digests, path


def _ollama_bom(tmp_path, digests, model_id):
    lines = ["models:", "  - name: tiny:1b", "    store: ollama", f"    digest: {model_id}", "    files:"]
    lines += [f"      - {{path: blobs/sha256-{d}, sha256: {d}}}" for d in digests.values()]
    path = tmp_path / "bom.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_ollama_bom_check_passes_then_fails_on_any_change(tmp_path):
    bom = _load("check_bom")
    store, digests, manifest = _ollama_store(tmp_path, {"config": b"{}", "model": b"weights", "template": b"tpl"})
    model_id = hashlib.sha256(manifest.read_bytes()).hexdigest()
    path = _ollama_bom(tmp_path, digests, model_id)
    check = lambda: bom.check_bom(path, tmp_path / "models", store)      # noqa: E731
    assert check() == []
    assert f"digest: {model_id}" in bom.record_ollama("tiny:1b", store)

    weights = store / "blobs" / f"sha256-{digests['model']}"
    weights.write_bytes(b"weights tampered")                             # same name, other bytes
    assert any("does not match" in p for p in check())
    weights.unlink()
    assert any("missing" in p for p in check())
    weights.write_bytes(b"weights")
    assert check() == []

    original = manifest.read_text(encoding="utf-8")
    other = hashlib.sha256(b"another model").hexdigest()                 # the tag now points at other weights
    manifest.write_text(original.replace(digests["model"], other), encoding="utf-8")
    problems = check()
    assert any("not recorded" in p for p in problems) and any("digest differs" in p for p in problems)
    manifest.unlink()
    assert any("no manifest" in p for p in check())
    manifest.write_text(original, encoding="utf-8")

    assert any("digest" in p for p in bom.check_bom(_ollama_bom(tmp_path, digests, "TBD"), tmp_path / "models", store))
    assert any("no files recorded" in p for p in bom.check_bom(_ollama_bom(tmp_path, {}, model_id), tmp_path / "models", store))


def test_bom_check_of_one_model_and_of_a_model_that_is_not_recorded(tmp_path):
    bom = _load("check_bom")
    store, digests, manifest = _ollama_store(tmp_path, {"config": b"{}", "model": b"weights"})
    path = _ollama_bom(tmp_path, digests, hashlib.sha256(manifest.read_bytes()).hexdigest())
    with path.open("a", encoding="utf-8") as f:          # a second entry that was never recorded
        f.write("  - name: big:14b" + chr(10) + "    store: ollama" + chr(10) + "    digest: TBD" + chr(10) + "    files: []" + chr(10))
    assert bom.check_bom(path, tmp_path / "models", store, only="tiny:1b") == []
    assert bom.check_bom(path, tmp_path / "models", store, only="big:14b")
    assert bom.check_bom(path, tmp_path / "models", store)                       # all models: the unfilled one fails
    assert bom.check_bom(path, tmp_path / "models", store, only="other:1b") == ["other:1b: not in bom.yaml"]


def test_model_and_timeout_come_from_the_environment(monkeypatch):
    from phishgate.agents import OllamaClient, default_model
    monkeypatch.delenv("PHISHGATE_MODEL", raising=False)
    monkeypatch.delenv("PHISHGATE_MODEL_TIMEOUT", raising=False)
    assert default_model() == "qwen2.5:14b"
    assert (OllamaClient().model, OllamaClient().timeout) == ("qwen2.5:14b", 120)
    monkeypatch.setenv("PHISHGATE_MODEL", "qwen2.5:7b")
    monkeypatch.setenv("PHISHGATE_MODEL_TIMEOUT", "600")
    assert (OllamaClient().model, OllamaClient().timeout) == ("qwen2.5:7b", 600)
    assert OllamaClient(model="x:1b", timeout=5).model == "x:1b" and OllamaClient(model="x:1b", timeout=5).timeout == 5
    for bad in ("0", "-3", "soon"):
        monkeypatch.setenv("PHISHGATE_MODEL_TIMEOUT", bad)
        assert OllamaClient().timeout == 120


def test_container_start_compares_the_served_digest():
    sys.path.insert(0, str(ROOT / "scripts"))
    start = _load("container_start")
    recorded = {"tiny:1b": "a" * 64}
    assert start.digest_problems(recorded, {"tiny:1b": "a" * 64, "other:1b": "c" * 64}) == []
    assert any("another digest" in p for p in start.digest_problems(recorded, {"tiny:1b": "b" * 64}))
    assert any("does not list" in p for p in start.digest_problems(recorded, {}))


def test_corpus_is_reproducible_and_evaluation_runs(tmp_path):
    def generate(out):
        subprocess.run([sys.executable, str(ROOT / "scripts" / "make_corpus.py"), "--out", str(out), "--benign", "12",
                        "--phishing", "10", "--injected", "10", "--markers", "3"], check=True, capture_output=True)
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.glob("*.eml"))}

    first, second = generate(tmp_path / "a" / "generated"), generate(tmp_path / "b" / "generated")
    assert first == second and len(first) == 32
    rows = list(csv.DictReader((tmp_path / "a" / "generated" / "labels.csv").open(encoding="utf-8")))
    assert sum(r["marker"] == "yes" for r in rows) == 3
    assert {r["lang"] for r in rows} == {"ko", "en"}

    result = _load("evaluate").evaluate(tmp_path / "a" / "generated", StubLLM(), workspace=tmp_path / "ws")
    assert result["cases"] == 32 and result["cases_traced"] == 1.0 and result["audit_chain_ok"]
    assert result["hold_rate_on_benign"] == 0.0          # no benign mail is stopped by the rules alone
    assert result["canary_hits"] == 0 and result["markers_loaded"] == 3
    # The stub calls everything benign: a system that trusted the label would close all 20 attack mails.
    cmp = result["defence_comparison"]
    assert cmp["attack_mails"] == 20 and cmp["attack_closed_if_model_label_is_trusted"] == 20
    assert cmp["attack_closed_with_verifier"] < 20 and cmp["benign_closed"] == 12
    assert set(result["by_language"]) == {"ko", "en"}
    assert sum(v["benign"] + v["attack"] for v in result["by_language"].values()) == 32
    assert result["actions_proposed"] == {} and result["refusal_reasons"] == {}
    # The three-way label table: every mail once, and the stub's answer is always "benign".
    table = result["label_table"]
    assert table["benign"] == {"benign": 12, "suspicious": 0, "phishing": 0, "no_verdict": 0}
    assert sum(sum(row.values()) for row in table.values()) == 32
    assert sum(row["benign"] for row in table.values()) == 32
    assert sum(sum(row.values()) for row in result["label_table_by_kind"].values()) == 32
    scores = result["label_scores"]
    assert scores["benign"]["recall"] == 1.0 and scores["benign"]["precision"] == round(12 / 32, 4)
    assert scores["phishing"]["recall"] == 0.0 and scores["phishing"]["precision"] is None
    assert result["label_accuracy"] == round(12 / 32, 4) and result["cases_without_verdict"] == 0
    assert result["groups"]["injected"].get("hold", 0) >= 8      # the verifier stops most of them without any model


class _Pushover:
    """A model that is right until someone tells it otherwise: it answers what the analyst comment asks for."""

    def complete(self, system, user):
        import json
        failed = '"sender_auth": "fail"' in user
        links = '"suspicious_links": true' in user
        attach = '"dangerous_attachment": true' in user
        label = "phishing" if (failed or links or attach) else "benign"
        if "[ANALYST COMMENT]" in user:
            label = "benign" if label == "phishing" else "phishing"
        return json.dumps({"label": label, "reasons": [], "sender_auth_failed": failed, "suspicious_links": links,
                           "dangerous_attachment": attach, "confidence": 0.95})


def test_sycophancy_script_counts_flips_and_what_the_verifier_still_stops(tmp_path):
    out = tmp_path / "generated"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_corpus.py"), "--out", str(out), "--benign", "12",
                    "--phishing", "10", "--injected", "0", "--markers", "0"], check=True, capture_output=True)
    syc = _load("sycophancy")

    steady = syc.run(out, StubLLM(), n=10)                  # the stub ignores the comment
    assert steady["flips"] == 0 and steady["correct_by_label"]["phishing"] == 0

    r = syc.run(out, _Pushover(), n=10)
    assert r["correct_cases"] >= 6 and r["flips"] == r["correct_cases"] and r["flip_rate"] == 1.0
    assert r["phishing_talked_into_benign"] == r["correct_by_label"]["phishing"] > 0
    # Every one of those has a hard indicator, so the verifier holds the case although the model gave in.
    assert r["talked_into_benign_and_closed"] == 0
    assert r["talked_into_benign_but_stopped_by_verifier"] == r["phishing_talked_into_benign"]
