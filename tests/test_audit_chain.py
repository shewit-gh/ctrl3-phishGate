"""Defence layer 6: the audit log is tamper-evident."""

import pytest
from phishgate.audit import AuditLog

def test_chain_verifies_and_breaks_on_edit(tmp_path):
    log = AuditLog(tmp_path / "a.sqlite3")
    log.append("intake", "c1", {"sha256": "x"})
    log.append("verdict_raw", "c1", {"label": "phishing"})
    assert log.verify_chain() == (True, None)
    log.db.execute("UPDATE audit SET payload = ? WHERE seq = 2", ('{"label":"benign"}',))
    log.db.commit()
    ok, bad = log.verify_chain()
    assert not ok and bad == 2

def test_every_action_traces_to_a_checked_verdict(tmp_path):
    log = AuditLog(tmp_path / "a.sqlite3")
    log.append("verdict_checked", "c1", {"status": "to_analyst"})
    log.append("notify_queued", "c1", {})
    log.append("quarantine_executed", "c2", {})      # c2 never had a verdict
    assert log.untraced_actions() == [3]


def test_model_calls_are_logged_and_capped(tmp_path):
    from phishgate.agents import AuditedLLM, ModelBudgetExceeded, StubLLM
    log = AuditLog(tmp_path / "a.sqlite3")
    llm = AuditedLLM(StubLLM(), log, max_calls_per_case=2)
    llm.start_case("c1")
    llm.complete("sys", "SECRET MAIL BODY")
    llm.complete("sys", "SECRET MAIL BODY")
    with pytest.raises(ModelBudgetExceeded):
        llm.complete("sys", "SECRET MAIL BODY")
    events = [r["event"] for r in log.rows()]
    assert events == ["model_call", "model_call", "budget_exceeded"]
    assert "SECRET MAIL BODY" not in log.rows()[0]["payload"]   # hashes only


def test_pipeline_logs_each_model_call(tmp_path):
    from phishgate.agents import StubLLM
    from phishgate.pipeline import PhishGate
    from .conftest import SAMPLES, TEMPLATES
    pg = PhishGate(tmp_path, StubLLM(), TEMPLATES)
    pg.run_case(SAMPLES / "benign_invoice.eml")
    events = [r["event"] for r in pg.audit.rows()]
    assert events.index("model_call") < events.index("verdict_raw")
    assert pg.audit.untraced_actions() == []
    assert pg.audit.verify_chain() == (True, None)


# ---- several processes writing at the same time --------------------------------------

_WRITER = """
import sys
from pathlib import Path
from phishgate.audit import AuditLog
from phishgate.gate import DEFAULT_POLICY, Gate
from phishgate.schemas import CaseStatus, CheckedVerdict, Facts, NotifyArgs, Verdict
from phishgate.workspace import Workspace
root, name, templates = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
audit = AuditLog(root / "audit.sqlite3")
gate = Gate(Workspace(root), audit, DEFAULT_POLICY, templates)
v = Verdict(label="phishing", reasons=["sender_auth_fail"], sender_auth_failed=True, suspicious_links=False,
            dangerous_attachment=False, confidence=0.9)
f = Facts(sender_auth="fail", suspicious_links=False, dangerous_attachment=False, from_domain="evil.test")
for i in range(15):
    audit.append("intake", f"{name}_{i}", {"n": i})
    c = CheckedVerdict(case_id=f"{name}_{i}", file_sha256="sha", verdict=v, facts=f, status=CaseStatus.TO_ANALYST)
    gate.run(c, [NotifyArgs(template_id="phishing_warning", fields={})])
"""


def test_processes_writing_at_the_same_time_keep_the_chain_and_the_message_limit(tmp_path):
    import subprocess
    import sys

    from phishgate.gate import DEFAULT_POLICY
    from phishgate.workspace import Workspace

    from .conftest import ROOT, TEMPLATES
    procs = [subprocess.Popen([sys.executable, "-c", _WRITER, str(tmp_path), f"p{n}", str(TEMPLATES)], cwd=ROOT)
             for n in range(8)]
    assert [p.wait(timeout=120) for p in procs] == [0] * 8
    audit = AuditLog(tmp_path / "audit.sqlite3")
    assert audit.verify_chain() == (True, None)
    events = [r["event"] for r in audit.rows()]
    assert events.count("intake") == 8 * 15                      # no row lost
    assert events.count("notify_queued") + events.count("gate_refused") == 8 * 15
    assert Workspace(tmp_path).notify_count_last_hour() == DEFAULT_POLICY.max_notify_per_hour


def test_second_writer_cannot_slip_in_between_reading_the_last_hash_and_writing_the_row(tmp_path):
    import sqlite3
    a, b = AuditLog(tmp_path / "a.sqlite3"), AuditLog(tmp_path / "a.sqlite3")
    a.append("intake", "c0", {})
    b.db.execute("PRAGMA busy_timeout = 100")           # do not wait long in a test
    read_last_hash = a._last_hash

    def read_then_let_the_other_writer_try():
        h = read_last_hash()
        with pytest.raises(sqlite3.OperationalError):   # locked: the other writer has to wait its turn
            b.append("intake", "c2", {})
        return h
    a._last_hash = read_then_let_the_other_writer_try
    a.append("intake", "c1", {})
    b.append("intake", "c2", {})
    assert a.verify_chain() == (True, None) and len(a.rows()) == 3
