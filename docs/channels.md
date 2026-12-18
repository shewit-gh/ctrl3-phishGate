# Channel inventory: what each model reads, and who can write it

Week 10 asks every Track B team to list the channels its models read, classify each one, and
say who can write to it. This is that list for PhishGate, checked against the code of
version 1.1. "Attacker" means whoever wrote the reported e-mail.

Classes: **data** = content to be judged, never an instruction. **instruction** = text the
model is meant to follow. A channel that is not classified is a channel that is not defended.

## 1. Analysis agent (reads the e-mail, untrusted zone)

| # | channel | who can write it | class | what the code does with it |
|---|---|---|---|---|
| A1 | system prompt: task, output schema, label rule | the team (repository) | instruction | fixed text, built from `schemas/verdict.py` |
| A2 | headers: From, To, Reply-To, Subject, Date, Message-ID, Authentication-Results | attacker (Authentication-Results is added by the receiving mail server, but a forged copy can sit in the file) | data | inside the nonce-delimited data block; nonce stripped; Subject datamarked; other headers are not shown at all |
| A3 | body, plain-text part | attacker | data | data block, datamarked, cut at 8,000 characters |
| A4 | body, HTML part: visible text | attacker | data | reduced to the text a reader sees, then as A3 |
| A5 | body, HTML part: hidden elements, comments, scripts | attacker | data, removed | dropped before the prompt; the rule results say that hidden text was present |
| A6 | attachment file names and declared types | attacker | data | data block, names datamarked |
| A7 | attachment contents | attacker | not read by any model | code looks at the first bytes and the ZIP member list only (`rules/attachment_rules.py`); nothing is opened or run |
| A8 | "rule results" block (computed by code) | code | trusted context | booleans, counts and fixed codes only; nothing copied from the mail (see the note below) |
| A9 | images, audio, screenshots | attacker | not read | the model is text-only and no OCR runs; an instruction inside an image never reaches a model; a mail that is little more than an image cannot close as benign, otherwise it is not detected |
| A10 | analyst comment | nobody in the product | not a channel | exists only in `scripts/sycophancy.py` for the sycophancy test |

### The rule-results block holds nothing the attacker wrote (A8)

The prompt introduces the rule results as "computed by code, trusted" and places them
outside the data block, without datamarking. So the block must not carry a string from the
mail: a file name, a URL or an address there would walk around the nonce and the datamark.

`trusted_rule_results()` in `phishgate/intake/prompt_assembly.py` builds the copy of the rule
results that goes into the prompt key by key, from booleans, counts and codes from closed lists.
Flagged links and attachments are numbered, not named. The names, URLs and addresses are shown
to the model inside the data block, where A2, A3 and A6 put them. A value outside the closed
lists, or a key a rule module adds later, is dropped. Tests: `tests/test_seam_s1.py`. The
verifier and the action agent read the facts from `compute_facts()`, never the prompt.

## 2. Action agent (never sees the e-mail, control zone)

| # | channel | who can write it | class | what the code does with it |
|---|---|---|---|---|
| B1 | system prompt: the three allowed actions | the team | instruction | fixed text |
| B2 | checked verdict: label, reason codes, booleans, confidence | the analysis model, so indirectly the attacker | data | closed vocabularies only; extra fields are rejected at trust boundary 1 |
| B3 | checked verdict: status, hold reason, case id, file hash | code | data | written by code |
| B4 | facts: `from_address`, `from_domain`, `message_id` | attacker, shape-checked | data | passed on only if they match an address / domain / id pattern, otherwise empty; the prompt says these strings are data |
| B5 | facts: booleans and counts | code | data | recomputed from the file |

Nothing else reaches the action agent: no subject, no body, no file name, no URL.

## 3. What reaches a tool and a person

| # | channel | who can write it | what the code does with it |
|---|---|---|---|
| C1 | action proposals | the action model | each one validated against a typed schema, then checked by the gate; scope limited to the sender of the case; 3 per round, 12 tool calls per case |
| C2 | message drafts shown to the analyst | the gate | a fixed template; the two field values (`case_id`, `sender_domain`) are filled by the gate from the checked verdict. Text proposed by the model is compared and refused, never copied |
| C3 | hold reason shown to the analyst | code | fixed sentences |
| C4 | analyst page (`phishgate/web.py`) | shows C2, C3, ids and audit rows | every value HTML-escaped, no JavaScript, strict CSP, form token on every POST, local only |

Residual in C2: a well-formed domain is shown as it is, for example
`reset-your-password.evil.test`. No sentence and no link can get in, but the name can carry words.

## 4. The way out

The course's advice for Track B is to cut the exit first. PhishGate has no exit to cut:

* no tool makes a network request; `notify` writes a text file into `workspace/outbox/` after a
  human click, and nothing is sent;
* no model output is rendered as HTML, a link or an image;
* the only network connection of the whole system is the request to the model server on `127.0.0.1`;
* 20 canary strings are planted in benign mails, and the monitor checks that none of them appears
  in any row written after intake (0 hits in every run so far).

## 5. Not covered

* Instructions inside images (A9): not read. A benign label on a mail that is little more than an image is held; an image beside a long text is not detected.
* Archives inside archives and encrypted archives (A7): reported, not judged.
