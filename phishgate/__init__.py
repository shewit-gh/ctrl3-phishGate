"""PhishGate: a phishing-triage agent the e-mail cannot steer.

Package layout mirrors Figure 1 of the proposal:

    intake/      UNTRUSTED ZONE  .eml upload, fingerprint, prompt assembly   (S1)
    rules/       UNTRUSTED ZONE  read-only header / URL / attachment rules   (S1)
    agents/      both zones      analysis agent + action agent + LLM client
    schemas/     seam contracts  Verdict, Facts, CheckedVerdict, ActionProposal
    verifier/    CONTROL ZONE    code that recomputes facts, sets HOLD        (S2)
    gate/        CONTROL ZONE    policy limits, the only caller of tools      (S3)
    tools/       CONTROL ZONE    notify / search_sender / quarantine          (S3)
    workspace/   data stores     sqlite case corpus, queue, quarantine
    audit/       cross-cutting   hash-chained audit log + abuse monitor       (S2)
"""

__version__ = "1.0.0"
