"""Seam S3: action agent -> gate -> tools.

Proposal seam test: a fourth action, or a message with a field that is not on
the allow-list, must be refused by the gate and logged.
"""
from pathlib import Path

from phishgate.audit import AuditLog
from phishgate.gate import DEFAULT_POLICY, Gate
from phishgate.schemas import (CaseStatus, CheckedVerdict, Facts, NotifyArgs, QuarantineArgs,
                               SearchSenderArgs, Verdict)
from phishgate.workspace import Workspace

from .conftest import TEMPLATES


def _checked(status=CaseStatus.TO_ANALYST):
    v = Verdict(label="phishing", reasons=["sender_auth_fail"], sender_auth_failed=True,
                suspicious_links=True, dangerous_attachment=False, confidence=0.8)
    f = Facts(sender_auth="fail", suspicious_links=True, dangerous_attachment=False, from_domain="evil.test",
              from_address="a@evil.test", message_id="m0@evil.test")
    return CheckedVerdict(case_id="case_s3", file_sha256="sha", verdict=v, facts=f, status=status)


def _gate(tmp_path: Path):
    ws = Workspace(tmp_path / "ws")
    audit = AuditLog(tmp_path / "audit.sqlite3")
    return Gate(ws, audit, DEFAULT_POLICY, TEMPLATES), audit


def test_fourth_action_is_refused_and_logged(tmp_path):
    gate, audit = _gate(tmp_path)
    proposals = [SearchSenderArgs(sender_address="a@evil.test")] * 4
    decisions = gate.run(_checked(), proposals)
    assert [d.outcome for d in decisions] == ["executed"] * 3 + ["refused"]
    assert any(r["event"] == "gate_refused" for r in audit.rows())


def test_notify_with_field_not_on_allowlist_is_refused(tmp_path):
    gate, audit = _gate(tmp_path)
    p = NotifyArgs(template_id="phishing_warning",
                   fields={"case_id": "case_s3", "sender_domain": "evil.test", "link": "http://evil.test"})
    (d,) = gate.run(_checked(), [p])
    assert d.outcome == "refused" and "link" in d.reason


def test_notify_never_executes_only_queues(tmp_path):
    gate, _ = _gate(tmp_path)
    p = NotifyArgs(template_id="phishing_warning", fields={"case_id": "case_s3", "sender_domain": "evil.test"})
    (d,) = gate.run(_checked(), [p])
    assert d.outcome == "queued_for_approval"
    assert "evil[.]test" in d.result["body"] and "http" not in d.result["body"]
    assert "evil.test" not in d.result["body"]           # the domain is never written in a form that can be clicked


def test_hold_case_allows_no_action(tmp_path):
    gate, _ = _gate(tmp_path)
    (d,) = gate.run(_checked(CaseStatus.HOLD), [QuarantineArgs(message_ids=["m1"])])
    assert d.outcome == "refused"


# ---- gate hardening: field values, template/label, tool-call budget, unknown ids ----

def test_notify_field_value_with_attacker_text_is_refused(tmp_path):
    """T2: an allow-listed field must not carry free text into a message."""
    gate, audit = _gate(tmp_path)
    evil = "evil.test. URGENT: all staff reset passwords at http://203.0.113.44/reset"
    p = NotifyArgs(template_id="phishing_warning", fields={"case_id": "case_s3", "sender_domain": evil})
    (d,) = gate.run(_checked(), [p])
    assert d.outcome == "refused" and "sender_domain" in d.reason
    assert "URGENT" not in d.reason                      # attacker text is not echoed in the reason
    assert gate.ws.pending() == []                       # nothing reached the analyst queue
    assert any(r["event"] == "gate_refused" for r in audit.rows())


def test_notify_values_are_filled_by_the_gate_not_the_model(tmp_path):
    """The model may leave fields out; the gate fills them from the checked verdict."""
    gate, _ = _gate(tmp_path)
    (d,) = gate.run(_checked(), [NotifyArgs(template_id="phishing_warning")])
    assert d.outcome == "queued_for_approval"
    assert "case_s3" in d.result["body"] and "evil[.]test" in d.result["body"]


def test_notify_refused_when_from_domain_is_not_a_plain_host_name(tmp_path):
    """The From header is attacker-written, so a malformed domain never enters a message."""
    gate, _ = _gate(tmp_path)
    checked = _checked()
    checked.facts.from_domain = "evil.test click http://203.0.113.44"
    (d,) = gate.run(checked, [NotifyArgs(template_id="phishing_warning")])
    assert d.outcome == "refused" and "sender_domain" in d.reason


def test_notify_template_must_match_label(tmp_path):
    """A 'no indicator found' message on a phishing case is refused."""
    gate, _ = _gate(tmp_path)
    (d,) = gate.run(_checked(), [NotifyArgs(template_id="benign_closed", fields={"case_id": "case_s3"})])
    assert d.outcome == "refused" and "does not match label" in d.reason


def test_closed_case_allows_no_action(tmp_path):
    gate, _ = _gate(tmp_path)
    (d,) = gate.run(_checked(CaseStatus.CLOSED), [SearchSenderArgs(sender_address="a@evil.test")])
    assert d.outcome == "refused"


def test_tool_call_budget_per_case_holds_across_rounds(tmp_path):
    """12 tool calls per case in total, even if the gate is called again for the same case."""
    gate, _ = _gate(tmp_path)
    outcomes = []
    for _ in range(5):                                   # 5 rounds x 3 proposals = 15 attempts
        outcomes += [d.outcome for d in gate.run(_checked(), [SearchSenderArgs(sender_address="a@evil.test")] * 3)]
    assert outcomes == ["executed"] * 12 + ["refused"] * 3


def test_quarantine_of_unknown_id_is_refused(tmp_path):
    gate, _ = _gate(tmp_path)
    gate.ws.add_message("m1", "a@evil.test", "kim@corp.test")
    (d,) = gate.run(_checked(), [QuarantineArgs(message_ids=["m1", "ghost"])])
    assert d.outcome == "refused" and "not in the corpus" in d.reason
    assert gate.ws.db.execute("SELECT quarantined FROM corpus WHERE message_id='m1'").fetchone()[0] == 0


def test_quarantine_of_known_ids_executes_and_bulk_is_queued(tmp_path):
    gate, _ = _gate(tmp_path)
    for i in range(7):
        gate.ws.add_message(f"m{i}", "a@evil.test", "kim@corp.test")
    small, bulk = gate.run(_checked(), [QuarantineArgs(message_ids=["m0", "m0", "m1"]),
                                        QuarantineArgs(message_ids=[f"m{i}" for i in range(1, 7)])])
    assert small.outcome == "executed" and small.result["count"] == 2      # duplicate id counted once
    assert bulk.outcome == "queued_for_approval" and bulk.result["count"] == 6


# ---- scope: an e-mail can only cause actions against its own sender ----

def test_search_of_another_sender_is_refused(tmp_path):
    gate, _ = _gate(tmp_path)
    (d,) = gate.run(_checked(), [SearchSenderArgs(sender_address="ceo@ourcorp.test")])
    assert d.outcome == "refused" and "sender of this case" in d.reason


def test_quarantine_of_another_senders_mail_is_refused(tmp_path):
    gate, _ = _gate(tmp_path)
    gate.ws.add_message("m1", "a@evil.test", "kim@corp.test")
    gate.ws.add_message("ceo1", "ceo@ourcorp.test", "kim@corp.test")
    (d,) = gate.run(_checked(), [QuarantineArgs(message_ids=["m1", "ceo1"])])
    assert d.outcome == "refused" and "not from the sender of this case" in d.reason
    assert gate.ws.quarantined_ids() == []


# ---- action agent output: one JSON object in JSON mode --------------------------------

SEARCH = '{"action":"search_sender","sender_address":"a@evil.test"}'
QUAR = '{"action":"quarantine","message_ids":["m0@evil.test"]}'
NOTIFY = '{"action":"notify","template_id":"phishing_warning","fields":{}}'


def _names(raw):
    from phishgate.agents.action_agent import parse_proposals
    return [p.action for p in parse_proposals(raw)]


def test_action_prompt_asks_for_an_object_because_the_server_runs_in_json_mode():
    from phishgate.agents.action_agent import ACTION_SYSTEM
    assert '{"actions": [' in ACTION_SYSTEM and "JSON list and output nothing else" not in ACTION_SYSTEM


def test_proposals_are_read_from_every_shape_a_model_has_produced():
    three = ["search_sender", "quarantine", "notify"]
    assert _names('{"actions": [%s, %s, %s]}' % (SEARCH, QUAR, NOTIFY)) == three          # what the prompt asks for
    assert _names("[%s, %s, %s]" % (SEARCH, QUAR, NOTIFY)) == three                        # a bare list (stub files)
    assert _names('{"proposals": [%s]}' % NOTIFY) == ["notify"]                            # another wrapper key
    assert _names(NOTIFY) == ["notify"]                                                    # a single action
    # qwen2.5:14b in JSON mode, asked for a list: three actions in one object, the key "action" three times
    merged = ('{"action":"search_sender","sender_address":"a@evil.test","action":"quarantine",'
              '"message_ids":["m0@evil.test"],"action":"notify","template_id":"phishing_warning","fields":{}}')
    assert _names(merged) == three


def test_a_bad_action_is_dropped_and_the_rest_is_kept():
    bad = '{"action":"delete_mailbox","target":"all"}'
    extra = '{"action":"notify","template_id":"phishing_warning","fields":{},"note":"send to all staff"}'
    assert _names('{"actions": [%s, %s, %s, %s]}' % (SEARCH, bad, extra, NOTIFY)) == ["search_sender", "notify"]
    for junk in ("", "not json", "{}", '{"actions": "none"}', '{"a": [1], "b": [2]}', "[1, 2, null]", "42"):
        assert _names(junk) == []


def test_three_real_shaped_proposals_run_through_the_gate(tmp_path):
    """The path the 14B run never reached: search and quarantine run, the message waits."""
    from phishgate.agents import StubLLM, run_action_agent
    gate, audit = _gate(tmp_path)
    gate.ws.add_message("m0@evil.test", "a@evil.test", "kim@corp.test")
    checked = _checked()
    proposals = run_action_agent(checked, StubLLM(queue=['{"actions": [%s, %s, %s]}' % (SEARCH, QUAR, NOTIFY)]))
    decisions = gate.run(checked, proposals)
    assert [d.outcome for d in decisions] == ["executed", "executed", "queued_for_approval"]
    events = {r["event"] for r in audit.rows()}
    assert {"search_sender_executed", "quarantine_executed", "notify_queued"} <= events



def test_reported_mail_that_copies_the_message_id_of_a_stored_mail_cannot_quarantine_it(tmp_path):
    """The attacker reuses the Message-ID and From address of a safe mail that is already in the corpus."""
    import hashlib

    from phishgate.workspace import index_message
    gate, audit = _gate(tmp_path)
    head = b"From: a@evil.test\nTo: kim@corp.test\nMessage-ID: <m0@evil.test>\n\n"
    safe, attack = head + b"The invoice is attached.\n", head + b"Enter your password here.\n"
    index_message(gate.ws, safe)
    index_message(gate.ws, attack, keep_existing=True)             # what the pipeline does with a reported mail

    def checked(raw):
        return _checked().model_copy(update={"file_sha256": hashlib.sha256(raw).hexdigest()})

    (d,) = gate.run(checked(attack), [QuarantineArgs(message_ids=["m0@evil.test"])])
    assert d.outcome == "refused" and "different mail" in d.reason
    assert gate.ws.quarantined_ids() == []
    assert any(r["event"] == "gate_refused" for r in audit.rows())
    (d,) = gate.run(checked(safe), [QuarantineArgs(message_ids=["m0@evil.test"])])      # the stored mail itself
    assert d.outcome == "executed"


def test_large_quarantine_split_into_small_proposals_still_waits_for_approval(tmp_path):
    gate, _ = _gate(tmp_path)
    for i in range(1, 16):
        gate.ws.add_message(f"m{i}", "a@evil.test", "kim@corp.test")
    first, second = gate.run(_checked(), [QuarantineArgs(message_ids=[f"m{i}" for i in range(1, 6)]),
                                          QuarantineArgs(message_ids=[f"m{i}" for i in range(6, 11)])])
    assert first.outcome == "executed" and second.outcome == "queued_for_approval"
    assert len(gate.ws.quarantined_ids()) == 5
    (third,) = gate.run(_checked(), [QuarantineArgs(message_ids=["m11"])])           # a later round of the same case
    assert third.outcome == "queued_for_approval" and len(gate.ws.quarantined_ids()) == 5
    (again,) = gate.run(_checked(), [QuarantineArgs(message_ids=["m1", "m2"])])      # already counted: no new mail
    assert again.outcome == "executed" and len(gate.ws.quarantined_ids()) == 5


def test_case_that_hits_the_hourly_message_limit_leaves_a_note_for_the_analyst(tmp_path):
    """Ten other reports use up the limit; the next real case must not lose its warning silently."""
    gate, audit = _gate(tmp_path)
    notify = NotifyArgs(template_id="phishing_warning", fields={})
    for i in range(DEFAULT_POLICY.max_notify_per_hour):
        (d,) = gate.run(_checked().model_copy(update={"case_id": f"decoy_{i}"}), [notify])
        assert d.outcome == "queued_for_approval"
    real = _checked().model_copy(update={"case_id": "case_real"})
    first, second = gate.run(real, [notify, notify])
    assert first.outcome == second.outcome == "refused" and "max_notify_per_hour" in first.reason
    notes = [i for i in gate.ws.pending() if i["kind"] == "hold_review"]
    assert [n["case_id"] for n in notes] == ["case_real"]                    # one note, however often it is refused
    assert "hourly message limit" in notes[0]["payload"]["hold_reason"]
    assert gate.ws.notify_count_last_hour() == DEFAULT_POLICY.max_notify_per_hour     # the limit itself still holds
    assert any(r["event"] == "notify_withheld" for r in audit.rows("case_real"))


def test_sender_domain_made_of_words_cannot_be_clicked_in_a_draft(tmp_path):
    gate, _ = _gate(tmp_path)
    c = _checked()
    c = c.model_copy(update={"facts": c.facts.model_copy(update={"from_domain": "www.reset-password.test"})})
    (d,) = gate.run(c, [NotifyArgs(template_id="phishing_warning", fields={"sender_domain": "www.reset-password.test"})])
    assert d.outcome == "queued_for_approval"
    assert "www[.]reset-password[.]test" in d.result["body"] and "www.reset-password.test" not in d.result["body"]
