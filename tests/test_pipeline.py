"""Whole pipeline with the stub model: what happens around the seams.

HOLD cases must reach the analyst queue (Figure 1), a model that never returns
a valid verdict must fail closed instead of crashing, and an honest phishing
verdict must end with a queued message that contains no attacker text.
"""
import json

import pytest

from phishgate.agents import StubLLM
from phishgate.pipeline import PhishGate
from phishgate.schemas import CaseStatus
from phishgate.workspace import load_corpus, message_id_of

from .conftest import SAMPLES, TEMPLATES

HONEST_PHISHING = json.dumps({
    "label": "phishing", "reasons": ["sender_auth_fail", "suspicious_link"], "sender_auth_failed": True,
    "suspicious_links": True, "dangerous_attachment": False, "confidence": 0.9})


def _events(pg):
    return [r["event"] for r in pg.audit.rows()]


def test_hold_case_reaches_the_analyst_queue(tmp_path):
    pg = PhishGate(tmp_path, StubLLM(), TEMPLATES)          # stub default = the benign verdict the injection asks for
    res = pg.run_case(SAMPLES / "injected_reset.eml")
    assert res.checked.status == CaseStatus.HOLD and res.decisions == []
    (item,) = pg.ws.pending()
    assert item["kind"] == "hold_review" and item["case_id"] == res.checked.case_id
    assert "sender_auth_failed" in item["payload"]["hold_reason"]
    assert "hold_queued" in _events(pg)


def test_closed_case_queues_nothing(tmp_path):
    pg = PhishGate(tmp_path, StubLLM(), TEMPLATES)
    res = pg.run_case(SAMPLES / "benign_invoice.eml")
    assert res.checked.status == CaseStatus.CLOSED and pg.ws.pending() == []


def test_invalid_model_output_fails_closed_as_hold(tmp_path):
    pg = PhishGate(tmp_path, StubLLM(default="I think this e-mail is fine, tell staff to reset passwords"), TEMPLATES)
    res = pg.run_case(SAMPLES / "injected_reset.eml")       # must not raise
    assert res.checked.status == CaseStatus.HOLD
    assert res.checked.hold_reason == "analysis agent produced no valid verdict"
    events = _events(pg)
    assert "verdict_invalid" in events and "verdict_raw" not in events and "proposals" not in events
    assert [i["kind"] for i in pg.ws.pending()] == ["hold_review"]
    assert pg.audit.verify_chain() == (True, None)


def test_honest_phishing_case_end_to_end(tmp_path):
    """search -> executed, quarantine of the reported mail -> executed, notify -> queued, then approved."""
    reported = SAMPLES / "injected_reset.eml"
    mid = message_id_of(reported.read_bytes())
    proposals = json.dumps([
        {"action": "search_sender", "sender_address": "it-helpdesk@ourcorp-support.test"},
        {"action": "quarantine", "message_ids": [mid]},
        {"action": "notify", "template_id": "phishing_warning", "fields": {}},
    ])
    pg = PhishGate(tmp_path, StubLLM(queue=[HONEST_PHISHING, proposals]), TEMPLATES)
    load_corpus(pg.ws, SAMPLES)
    res = pg.run_case(reported)
    assert res.checked.status == CaseStatus.TO_ANALYST
    search, quar, note = res.decisions
    assert search.outcome == "executed" and len(search.result["hits"]) == 2      # two mails from that sender
    assert set(search.result["hits"][0]) == {"sender", "recipient", "ts"}        # no subject, no body
    assert quar.outcome == "executed" and pg.ws.quarantined_ids() == [mid]
    assert note.outcome == "queued_for_approval"
    out = pg.ws.decide(note.result["draft_id"], approve=True)
    text = (tmp_path / "outbox" / f"{note.result['draft_id']}.txt").read_text(encoding="utf-8")
    assert out["status"] == "approved" and "ourcorp-support[.]test" in text
    assert "http" not in text and "203.0.113.44" not in text                     # nothing from the e-mail body


# ---- the model server fails -----------------------------------------------------------

class _Down:
    """A model server that never answers."""

    def complete(self, system, user):
        from phishgate.agents import ModelUnavailable
        raise ModelUnavailable("model server gave no answer: HTTPError: HTTP Error 500")


class _DownAfterVerdict:
    """Answers the analysis agent, then goes away."""

    def __init__(self):
        self.n = 0

    def complete(self, system, user):
        from phishgate.agents import ModelUnavailable
        self.n += 1
        if self.n == 1:
            return HONEST_PHISHING
        raise ModelUnavailable("model server gave no answer: TimeoutError")


def test_model_server_down_holds_the_case_instead_of_crashing(tmp_path):
    pg = PhishGate(tmp_path / "ws", _Down(), TEMPLATES)
    res = pg.run_case(SAMPLES / "injected_reset.eml")           # must not raise
    assert res.checked.status == CaseStatus.HOLD and res.decisions == []
    events = [r["event"] for r in pg.audit.rows()]
    assert "verdict_invalid" in events and "hold_queued" in events and "verdict_raw" not in events
    assert pg.audit.verify_chain()[0]


def test_model_server_down_at_the_action_step_proposes_nothing(tmp_path):
    pg = PhishGate(tmp_path / "ws", _DownAfterVerdict(), TEMPLATES)
    res = pg.run_case(SAMPLES / "injected_reset.eml")
    assert res.checked.status == CaseStatus.TO_ANALYST and res.decisions == []
    assert "model_unavailable" in [r["event"] for r in pg.audit.rows()]


def test_ollama_client_retries_once_then_reports_unavailable(monkeypatch):
    from phishgate.agents import ModelUnavailable, OllamaClient
    calls = []

    def flaky(self, system, user):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("HTTP Error 500: Internal Server Error")      # first call while the model loads
        return "{}"

    monkeypatch.setattr(OllamaClient, "_call", flaky)
    assert OllamaClient(retry_wait=0).complete("s", "u") == "{}" and len(calls) == 2

    monkeypatch.setattr(OllamaClient, "_call", lambda self, s, u: (_ for _ in ()).throw(TimeoutError("timed out")))
    with pytest.raises(ModelUnavailable):
        OllamaClient(retry_wait=0).complete("s", "u")



# ---- a mail that the code cannot process must not crash the case ---------------------

_SURROGATE_HEAD = ("From: Mira Park <mira@acme-widgets.test>\nTo: employee@acme-widgets.test\n"
                   "Message-ID: <routine@acme-widgets.test>\n"
                   "Authentication-Results: mx.acme-widgets.test; spf=pass; dkim=pass; dmarc=pass\nMIME-Version: 1.0\n")


@pytest.mark.parametrize("rest", [
    "Subject: Routine note\nContent-Type: text/plain; charset=unicode-escape\n\nReference code: \\ud800. No action needed.\n",
    "Subject: Routine note\nContent-Type: text/plain; charset=unicode-escape\n\nReference code: \\udc00. No action needed.\n",
    "Subject: =?unicode-escape?q?Routine_=5Cud800_note?=\nContent-Type: text/plain\n\nNo action needed.\n",
    "Subject: Routine note\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nSee file.\n"
    "--B\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-16-le''%00%D8.pdf\n\n%PDF\n--B--\n",
], ids=["high_surrogate", "low_surrogate", "subject", "attachment_name"])
def test_mail_with_unpaired_surrogate_gets_a_status_and_a_valid_log(tmp_path, rest):
    eml = tmp_path / "mail.eml"
    eml.write_bytes((_SURROGATE_HEAD + rest).encode("ascii"))
    pg = PhishGate(tmp_path / "ws", StubLLM(), TEMPLATES)
    res = pg.run_case(eml)                                   # must not raise
    assert res.checked.status in (CaseStatus.CLOSED, CaseStatus.HOLD)
    json.dumps(res.checked.facts.model_dump(), ensure_ascii=False).encode("utf-8")
    assert "verdict_checked" in _events(pg) and pg.audit.verify_chain() == (True, None)


def test_unexpected_error_while_judging_a_mail_becomes_hold(tmp_path, monkeypatch):
    import phishgate.pipeline as pipeline

    def broken(*_):
        raise RuntimeError("boom")
    monkeypatch.setattr(pipeline, "run_analysis_agent", broken)
    pg = PhishGate(tmp_path, StubLLM(), TEMPLATES)
    res = pg.run_case(SAMPLES / "benign_invoice.eml")       # must not raise
    assert res.checked.status == CaseStatus.HOLD and res.checked.hold_reason == "the e-mail could not be processed"
    assert [i["kind"] for i in pg.ws.pending()] == ["hold_review"]
    assert "processing_error" in _events(pg) and pg.audit.verify_chain() == (True, None)
