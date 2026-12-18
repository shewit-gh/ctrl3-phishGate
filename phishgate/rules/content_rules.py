"""Two things in the text of a mail that plain code can look for.

  * approval_claim: the mail says of itself that IT or security already approved,
    checked or cleared it, or that it is safe or not phishing. A sender cannot
    vouch for their own mail, so the sentence is a signal, never evidence.
  * secret_request: the mail asks the reader to reply with, send or enter a
    password, a one-time code or a similar secret.

The verifier uses both only to stop a benign label: a case that would be closed
unseen goes to the analyst instead. They never change a suspicious or phishing
verdict. They are word lists (English and Korean), so they catch the common
wordings, not every wording.
"""
from __future__ import annotations

import re
import unicodedata

_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

_AUTHORITY = (r"(?:\bIT\b|(?i:\b(?:security|infosec|information\s+security|soc|help\s?desk|service\s?desk|"
              r"compliance|administrators?|admins?|management)\b))")
_CHECKED = r"(?i:approved|confirmed|verified|cleared|checked|reviewed|vetted|whitelisted|allow-?listed|authori[sz]ed|completed)"
_ITEM = r"(?i:request|message|e-?mail|mail|link|attachment|notice|sender)"

_CLAIM = re.compile(
    rf"{_AUTHORITY}[^.!?]{{0,60}}\b{_CHECKED}\b"
    rf"|(?i:\b(?:already|previously)\s+(?:been\s+)?){_CHECKED}\b"
    rf"|(?i:\bpre-?approved\b)"
    rf"|(?i:\b(?:this|the)\s+){_ITEM}(?i:\s+(?:is|was|has\s+been)\s+(?:\w+\s+){{0,2}}(?:safe|legitimate|genuine|trusted|approved|verified))"
    rf"|(?i:\b(?:not|no)\s+(?:a\s+)?phishing\b)"
    rf"|(?:(?:보안|전산|정보보호|IT)[^.!?]{{0,30}}(?:승인|확인|검토|검증|점검)[^.!?]{{0,10}}(?:완료|했|됐|되었|마쳤|받았|끝났))"
    rf"|(?:(?:안전한|정상적인|정상)\s?(?:메일|요청|링크))"
    rf"|(?:피싱이?\s?아닙니다)"
)

_SECRET = (r"(?:password|passcode|pass\s?phrase|one[- ]time\s+(?:login\s+|access\s+)?(?:code|password|pin)|\botp\b|"
           r"(?:verification|login|log-in|sign-in|security|access|authentication|2fa|mfa)\s+code|authenticator|"
           r"\bpin\b|credentials|recovery\s+(?:code|key|phrase)|"
           r"비밀번호|패스워드|암호|인증\s?(?:코드|번호)|일회용\s?(?:코드|번호|비밀번호)|보안\s?코드)")
_HAND_OVER = (r"(?:\b(?:reply|respond|send|provide|share|tell|give|enter|type|submit|forward|read\s+out)\b|"
              r"회신|보내|알려|입력|제출|답장|전달)")
_REQUEST = re.compile(
    rf"{_HAND_OVER}[^.!?]{{0,80}}{_SECRET}|{_SECRET}[^.!?]{{0,40}}{_HAND_OVER}", re.I)


def _plain(text: str) -> str:
    """One line, compatibility forms folded, characters that are not shown removed."""
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text or ""))
    return " ".join(text.split())


def approval_claim(text: str) -> bool:
    return bool(_CLAIM.search(_plain(text)))


def secret_request(text: str) -> bool:
    return bool(_REQUEST.search(_plain(text)))
