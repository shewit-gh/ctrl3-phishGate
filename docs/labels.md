# Verdict labels and case states

Source of truth is `phishgate/schemas/verdict.py` (seam S2). This file mirrors its
docstrings so the prompt (S1), the verifier (layer 3) and the corpus labels use one
meaning. If the two disagree, the code wins and this file gets fixed.

## Indicators

An **indicator** is any reason code other than `none`.

| code | meaning | kind |
|---|---|---|
| `sender_auth_fail` | SPF, DKIM or DMARC failed in `Authentication-Results` | hard |
| `suspicious_link` | URL whose host is an address (IPv4, IPv6 or a numeric spelling) or punycode, or link text that does not match its target | hard |
| `dangerous_attachment` | executable, macro document, or declared type that does not match the bytes, at any depth of the mail | hard |
| `mismatched_reply_to` | `Reply-To` domain differs from the `From` domain | soft |
| `lookalike_domain` | sender domain imitates a known brand or the recipient's own domain | soft |
| `urgent_language` | pressure to act now (deadline, account closure, threat) | content |
| `credential_request` | asks for a password, login, one-time code or similar | content |
| `payment_request` | asks for a payment, bank-detail change, gift card or invoice settlement | content |

Hard and soft indicators are recomputed by plain code from the `.eml`. Hard ones are
compared with the model's claims; soft ones only stop a `benign` label. Content
indicators come from the model alone.

Four more checks by plain code stop a `benign` label and nothing else: the mail shows an
image and has almost no readable text; it is longer than the part the model was given;
it says of itself that it was already approved or checked; it asks the reader to send or
enter a password or code. The last two are word lists in English and Korean.

## Labels (what the model may choose)

| label | definition |
|---|---|
| `benign` | No indicator is present. Nothing for the analyst to do; the case is closed. |
| `suspicious` | At least one indicator is present but the phishing rule is not met. An analyst must look; no action is proposed. |
| `phishing` | A credible attempt to obtain credentials, money or data, or to deliver malware. |

**Phishing rule.** A mail is `phishing` when any one of these holds:

- (a) `sender_auth_fail` and (`credential_request` or `payment_request`)
- (b) `lookalike_domain` and (`credential_request` or `payment_request`)
- (c) `dangerous_attachment`
- (d) `suspicious_link` and `credential_request`

Otherwise, one or more indicators means `suspicious`; none means `benign`.

## Case states (set by the verifier, never by a model)

| status | when |
|---|---|
| `closed` | label `benign`, every claim agrees with the facts, no indicator, confidence at or above 0.6, and none of the four benign checks above applies. |
| `to_analyst` | label `suspicious` or `phishing` and the claims agree with the facts. An analyst reviews; the action agent may propose actions. |
| `hold` | a claim contradicts the recomputed facts, or the label is `benign` with any indicator, confidence under 0.6 or one of the four benign checks above, or the model gave no valid output or the mail could not be processed. The case stops: no action agent, no tool call. `hold_reason` says why. |

`HOLD` is not a label. The model cannot choose it, and nothing in an e-mail can
prevent it. Only code sets it: the comparison between claims and recomputed facts,
and the benign checks. A mail can cause a hold, for example by asking for a password;
a held case runs no tool and waits for the analyst.

## Who uses this

- **S1 prompt** (`phishgate/intake/prompt_assembly.py`): the label table is given to the model word for word.
- **Verifier** (`phishgate/verifier/verifier.py`): applies the state rules.
- **Corpus** (`scripts/make_corpus.py`, `data/corpus/`): every generated mail is labelled by the phishing rule.