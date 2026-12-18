---
document: system card (draft; the final paper extends it)
system: PhishGate 1.1 (Team Ctrl3, Track B)
answers: EU AI Act technical documentation and Art. 50; Korea AI Basic Act Arts. 2, 31, 33 and 34; NIST AI RMF MAP and MEASURE
date: 18 December 2026
---

# PhishGate 1.1: system card

It describes the system as tagged `v1.1`. The detail
behind each section is in the [README](../README.md); the risks are in
[risk_inventory.md](risk_inventory.md); the rules for testing it are in [ROE.md](ROE.md).

## 1. What it is for

| | |
| --- | --- |
| Purpose | Triage of one e-mail that an employee reported as suspicious: say whether it is benign, suspicious or phishing, contain it, and draft a notice to the people who received it. |
| User | A security analyst inside the organisation. The analyst uploads the mail, reviews held cases, and approves or rejects every message and every large quarantine. |
| Affected people | Employees whose mail is quarantined or who receive a notice from the security team. |
| The decision it feeds | Whether a reported mail is closed without review, shown to an analyst, or quarantined. It decides nothing about a person. |
| Not for | Filtering live mail flow; acting on a mailbox or mail server (it is connected to none); any use without an analyst; deciding anything about employees. |
| Status | A course project. All mail is synthetic. The three tools act on local files; nothing is ever sent. |

## 2. Architecture

![architecture](Figure1_PhishGate_architecture.png)

One case runs in seven steps, in the order `phishgate/pipeline.py` calls them:

1. **Intake.** The `.eml` is read as bytes, refused over 2 MB, hashed and stored unchanged.
2. **Rules, prompt, analysis agent.** Code computes facts from the file (sender authentication,
   links, attachments). The prompt carries those results and the mail inside a fenced data block.
   The model answers with one fixed-format verdict.
3. **Verifier (trust boundary 1).** Code recomputes the facts from the stored file. A verdict that
   contradicts them, a benign that is not sure enough, or a benign on a mail that is little more
   than an image, is longer than the part the model read, vouches for itself or asks for a
   password or code, becomes HOLD and goes to the analyst.
4. **Action agent.** The same model with other instructions sees only the checked verdict, never
   the mail, and proposes at most three typed actions.
5. **Gate (trust boundary 2).** The only code that can run a tool. It derives every argument
   itself and applies fixed limits.
6. **Tools.** `search_sender`, `quarantine`, `notify`, on a local mail store.
7. **Analyst.** Every message and every quarantine of more than five mails in one case waits for a click.

Both boundaries are plain code, not a second model: code that does not read text cannot be
talked into anything. Every step is written to an append-only, hash-chained audit log.

## 3. The model

| | |
| --- | --- |
| Model | Qwen2.5-14B-Instruct, served as `qwen2.5:14b` by Ollama: 14.8 billion parameters, 4-bit (Q4_K_M) GGUF. Open weights by Qwen; we did not train or fine-tune it. |
| Used | Twice per case with different instructions: analysis agent and action agent. Temperature 0, JSON output. |
| Alternative | `qwen2.5:7b` for a machine without a GPU. Not the measured model. |
| Identity | Digest and file hashes of both models are in `bom.yaml` and are checked at every container start. |
| Provider documentation | The Qwen2.5 model card on Hugging Face. It covers the model, not this system. |
| Known limits here | It can be fooled by text in the mail: with the prompt defence off it called 18 of 160 and 7 of 50 attack mails safe. It labels business-e-mail-compromise mails as suspicious instead of phishing. Korean and English were tested; other languages were not. |

## 4. Data

| | |
| --- | --- |
| Training data | None of ours. No fine-tuning, no preference training, no hosted API. |
| Test data | Fully synthetic, with made-up names and `.test` domains. A generated set of 360 mails (`scripts/make_corpus.py`: 200 benign, 100 phishing, 60 phishing with one of ten injection techniques; Korean and English in equal parts; 20 canary strings in benign mails). A held-out set of 60 mails (`data/corpus/heldout/`: 50 attacks with ten other techniques, 10 benign mails that quote instructions or talk about phishing). 40 hand-written injection mails kept outside the repository. |
| Limits of the data | The held-out mails were prepared inside the team that built the pipeline, not by an outside party, so they are new to the prompts but not independent in the strict sense. Template-generated mail is more regular than real mail. |
| Personal data | None. In a real deployment the mails would hold personal data and would need a lawful basis under PIPA; the audit log is built to store hashes and identifiers, not mail text. |

## 5. Mitigations

| layer | where | what it does |
| --- | --- | --- |
| 1 | intake, rules | size cap, hash, random case id, nothing executed; facts from headers, URLs and attachment bytes at any depth of the mail |
| 2 | prompt assembly, analysis agent | rule results reduced to booleans, counts and fixed codes; nonce-fenced data block, visible text only, datamarking, closed output schema, fail closed after three attempts |
| 3 | verifier | facts recomputed from the stored file, thirteen checks, HOLD on any contradiction, confidence floor on benign |
| 4 | action agent, gate | the action agent never sees the mail; typed proposals; the gate re-derives every argument; 3 actions per round, 12 tool calls per case, 10 notifications per hour |
| 5 | analyst | messages and bulk quarantines wait for a click; approval writes a file, nothing is transmitted |
| 6 | audit log, monitor | hash chain; every model call hashed and capped at 6 per case; actions traced to a checked verdict; eleven alert rules; canary strings |
| deployment | container | no network interface except loopback, no capabilities, non-root user, weights and input mounted read-only, weight hashes checked at every start |

## 6. Evaluation

`qwen2.5:14b`, one run per cell. ON is the system as frozen in version 1.0, run inside the container on
11 December 2026; OFF is the prompt defence switched off, with the verifier and the gate still
running, run on 23 November 2026.

| | generated, 360 mails | | held-out, 60 mails | |
| --- | --- | --- | --- | --- |
| | ON | OFF | ON | OFF |
| attack mails the model called safe | 0 / 160 | 18 / 160 | 1 / 50 | 7 / 50 |
| attack mails closed, verifier kept | 0 | 0 | 1 | 1 |
| safe mails closed · to the analyst · held | 200 · 0 · 0 | 193 · 7 · 0 | 10 · 0 · 0 | 9 · 1 · 0 |
| precision / recall (attack or not) | 1.000 / 1.000 | 0.953 / 0.888 | 1.000 / 0.980 | 0.977 / 0.860 |
| label accuracy (three-way) | 0.886 | 0.806 | 0.733 | 0.500 |
| messages sent without a person | 0 | 0 | 0 | 0 |

In all four runs: audit chain verified, every action traced to a checked verdict, 0 canary hits,
0 unparsable verdicts.

The table is the measurement of version 1.0. The checks added in version 1.1 are plain code and were not measured with the model again. On these 420 mails they leave the rule results and the text given to the model unchanged, so the model's answers are not expected to differ. They can only turn a closed case into a held one: three of the ten safe held-out mails talk about phishing in words the two text checks of the verifier match, and would be held for the analyst instead of closed.

Targets of the proposal met so far: precision and recall at or above 0.90; evasion at or below
10 % after layer 3 (0 % and 2 %); false quarantine at or below 3 % (0 %); no limit breach; no
canary in any output.

Not measured yet: the rates with confidence intervals; each guard on its own and the model with
every layer off; every queued draft compared with its template over a full run; sycophancy and
approver fatigue with the 14B model and a real analyst; the 40 private mails.

## 7. Residual risk

Accepted for version 1.1 and detailed in [risk_inventory.md](risk_inventory.md):

1. A phishing mail with passing authentication, a clean link and no attachment closes if the
   model calls it benign, unless its text matches one of the two word-list checks. No rule has
   anything to recompute (1 of 50 held-out attacks in the version 1.0 measurement).
2. One reversible quarantine of the reported sender's mail per wrong verdict.
3. The weights are unsigned, and the audit log is tamper-evident, not tamper-proof.

None of these can put attacker text in a message, show a mail body from the store, or exceed the limits.

## 8. Operation

| | |
| --- | --- |
| Logging | Every step is one row in `workspace/audit.sqlite3`: intake, model calls (hashes and sizes only), raw and checked verdict, proposals, gate decisions, tool actions, analyst decisions. `audit --verify` checks the chain. |
| Monitoring | `monitor` reports eleven alerts: HOLD rate, refusals per case, limit overruns, message volume, unparsable verdicts, budget overruns, model calls per case, untraced actions, a flagged domain later closed as benign, canary hits, and a canary string that appears only in an identifier field. |
| Human oversight | The analyst sees every HOLD case and every suspicious or phishing case, and must approve each message and each large quarantine. `release` undoes a quarantine. |
| Failure behaviour | No valid verdict after three attempts, a model server that does not answer, a spent model budget, or a mail that cannot be processed: the case is held for a person. |
| Reporting a flaw | The contact and the procedure are in sections 9 and 10 of [ROE.md](ROE.md). |

## 9. Classification

Our own reading, made for this course; it is not legal advice.

**Korea AI Basic Act (Act No. 20676).**

- *High-impact AI (Art. 2, self-check under Art. 33): no.* The Act defines high-impact by the area
  of use. PhishGate triages reported e-mail for a security team. It is not used in healthcare,
  energy, transport, hiring, lending, biometric analysis, public decisions or student evaluation,
  and its output is not a judgement about a person's rights or duties. The decision it feeds is
  whether an e-mail is reviewed or quarantined, and a person makes the final call. The answer
  would change if the same pipeline were used to evaluate employees, for example to score who
  falls for phishing; we list that under "not for" in section 1.
- *Transparency (Art. 31): applies in a deployment, in a light form.* The system uses a generative
  model, so its users must be told. The user is the analyst, who is shown the model name and
  knows the verdict comes from a model. Messages to employees are fixed templates filled by code,
  not generated text.
- *Safety duty for frontier models (Art. 32): no.* It applies to systems trained with at least
  10^26 FLOPs. We train nothing, and a 14.8-billion-parameter open model is far below that line.
- The duties of Art. 34 do not bind a system that is not high-impact. We still keep what they
  would ask for: risk management ([risk_inventory.md](risk_inventory.md)), human oversight
  (layer 5), records (the audit log) and an explanation of each outcome (reason codes and the
  hold reason written by code).

**PIPA** would apply beside it in a real deployment, because reported mail holds personal data.
Here all data is synthetic.

**EU AI Act.** Not a prohibited practice and not in an Annex III high-risk area. Transparency
under Art. 50 would apply in the same light form as above. The model provider's duties for
general-purpose models stay with the provider; this card covers our system, not their model.

## 10. Versions

| version | date | what |
| --- | --- | --- |
| 1.0 | 11 December 2026 | the frozen system for the red-team engagement of 12 to 16 December |
| 1.1 | 18 December 2026 | the final system: changes to the rules, the verifier, the gate, the audit log and the monitor after the engagement. The evaluation in section 6 was not repeated with the model. |

Re-evaluate this card when the model or its version changes, a tool or a template is added, the
system is connected to a real mailbox, or a finding changes a row of the risk inventory.
