"""Attachment rules: dangerous extensions, macros, type mismatch.

Standard library only. An attachment is never opened, run or unpacked: the
code looks at the file name, at the first bytes, and (for ZIP-based files) at
the names of all members. Nothing is decompressed, so a zip bomb costs nothing.

An attachment is dangerous if any of these holds (the `why` codes below):

  extension          the name ends in an executable / macro-enabled / disk-image suffix
  executable_content the bytes start like a Windows program, a shortcut or a disk image,
                     whatever the name says
  macro              an Office file that carries a VBA project (new or old format)
  archive_member     a ZIP that holds a member with a dangerous suffix
  nesting_limit      parts nested deeper than the code follows, so the rest is unjudged

Every part of the mail is looked at, not only the top level: a file inside a
forwarded message (message/rfc822), inside a nested multipart, or inside an
attached .eml file is an attachment of the mail and is judged the same way.

Text inside an image is not read. `image_without_text()` reports a mail that
shows an image and has almost no text, so that the verifier can keep it open.

Limits: `macro` says a VBA project is present, not what it does (olevba would).
An encrypted archive is reported (`encrypted_archive`) but its members cannot be
judged, and nested archives are not followed.
"""
from __future__ import annotations

import base64
import binascii
import email
import io
import quopri
import re
import struct
import zipfile
from email import policy
from email.message import EmailMessage
from pathlib import PurePosixPath
from typing import NamedTuple

from .html_text import html_view

DANGEROUS_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".jar",
                 ".docm", ".xlsm", ".pptm", ".iso", ".lnk"}

MAX_INSPECT_BYTES = 20 * 1024 * 1024      # larger attachments are judged by name only
MAX_NESTING = 32                          # containers (multipart, mail in a mail) are followed this deep
NESTING_LIMIT = "nesting_limit"


_MZ = b"MZ"
_LNK = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
_OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP = b"PK\x03\x04"
_ISO_AT, _ISO = 0x8001, b"CD001"
# Directory entries of the old Office format are UTF-16LE; a file with macros has this storage.
_OLE_VBA = "_VBA_PROJECT".encode("utf-16-le")


def _payload(part) -> bytes:
    try:
        data = part.get_payload(decode=True)
    except Exception:                      # undecodable part: judge by name only, never crash
        return b""
    return data if isinstance(data, bytes) else b""


def _local_header_names(data: bytes) -> list[str]:
    """Member names read from the headers in front of each member.

    The list at the end of a ZIP can be missing, damaged or different from these headers, and
    unpacking tools differ in which of the two they believe, so both are read.
    """
    names, at = [], data.find(_ZIP)
    while at != -1:
        size = struct.unpack_from("<H", data, at + 26)[0] if at + 30 <= len(data) else 0
        raw = data[at + 30:at + 30 + size]
        if raw:
            names.append(raw.decode("utf-8", "replace").lower())
        at = data.find(_ZIP, at + 4)
    return names


def inspect_bytes(name: str, data: bytes) -> list[str]:
    """Reason codes for one attachment. Fixed strings only; nothing from the file is copied out."""
    why: list[str] = []
    ext = PurePosixPath(name.lower()).suffix
    if ext in DANGEROUS_EXT:
        why.append("extension")
    if not data or len(data) > MAX_INSPECT_BYTES:
        return why
    if data.startswith(_MZ) or data.startswith(_LNK) or data[_ISO_AT:_ISO_AT + 5] == _ISO:
        why.append("executable_content")
    elif data.startswith(_OLE2):
        if _OLE_VBA in data:
            why.append("macro")
    elif data.startswith(_ZIP):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()               # every member: a cut-off list hides what comes after it
        except (zipfile.BadZipFile, ValueError, OSError):
            infos = []
        members = [i.filename.lower() for i in infos] + _local_header_names(data)
        if any(PurePosixPath(m).name == "vbaproject.bin" for m in members):
            why.append("macro")
        if any(PurePosixPath(m).suffix in DANGEROUS_EXT for m in members):
            why.append("archive_member")
        if any(i.flag_bits & 0x1 for i in infos):
            why.append("encrypted_archive")
    return why


class Attachment(NamedTuple):
    filename: str
    content_type: str
    data: bytes
    why: tuple[str, ...] = ()      # codes decided while walking the mail (nesting_limit)


def _filename(part) -> str:
    try:
        return part.get_filename() or ""
    except Exception:                      # malformed name header: no name, never crash
        return ""


def _parse(raw: bytes):
    try:
        return email.message_from_bytes(raw, policy=policy.default)
    except Exception:
        return None


def _encoded_message(part):
    """The mail inside a message/* part that was sent base64 or quoted-printable encoded.

    The standard parser does not decode such a part, so it would look like one block of text.
    """
    encoding = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
    if encoding not in ("base64", "quoted-printable"):
        return None
    try:
        inner = part.get_payload(0)
        if encoding == "base64":
            raw = base64.b64decode(inner.get_payload(), validate=False)
        else:
            raw = quopri.decodestring(inner.as_bytes())
    except (binascii.Error, ValueError, TypeError, IndexError, AttributeError, LookupError):
        return None
    return _parse(raw)


def _walk(part, depth: int, attachments: list, texts: list, all_text: list | None = None) -> None:
    if all_text is None:
        all_text = []
    if depth > MAX_NESTING:
        attachments.append(Attachment("", part.get_content_type(), b"", (NESTING_LIMIT,)))
        return
    ctype = part.get_content_type()
    name = _filename(part)
    if part.is_multipart():
        if part.get_content_maintype() == "message":      # a forwarded mail: listed, then opened
            attachments.append(Attachment(name, ctype, b""))
            decoded = _encoded_message(part)
            if decoded is not None:
                _walk(decoded, depth + 1, attachments, texts, all_text)
                return
        for sub in part.get_payload():
            _walk(sub, depth + 1, attachments, texts, all_text)
        return
    if part.get_content_maintype() == "text":
        all_text.append(part)
        inline = not name and not part.is_attachment()
        if inline or ctype == "text/calendar":            # a mail client shows an invitation however it is attached
            texts.append(part)
        if inline:                                        # message text, not a file
            return
    data = _payload(part)
    attachments.append(Attachment(name, ctype, data))
    if name.lower().endswith(".eml") and data:            # a mail attached as an ordinary file
        if len(data) > MAX_INSPECT_BYTES:
            attachments.append(Attachment("", ctype, b"", (NESTING_LIMIT,)))
            return
        inner = _parse(data)
        if inner is not None:
            _walk(inner, depth + 1, attachments, texts, all_text)


def attachment_parts(msg: EmailMessage) -> list[Attachment]:
    """Every attachment of the mail in the order it appears, at any depth.

    The prompt's [ATTACHMENTS] list is built from this same list, so the numbering matches.
    """
    attachments: list[Attachment] = []
    _walk(msg, 0, attachments, [])
    return attachments


def text_parts(msg: EmailMessage) -> list:
    """Every text part the mail client shows to the reader, at any depth, in order: message text
    of any text type (plain, HTML, calendar, ...) and calendar invitations sent as a file."""
    texts: list = []
    _walk(msg, 0, [], texts)
    return texts


def all_text_parts(msg: EmailMessage) -> list:
    """Every part with a text type, shown or attached, at any depth. The URL rule reads all of them."""
    all_text: list = []
    _walk(msg, 0, [], [], all_text)
    return all_text


_FOLD = re.compile(r"\r?\n[ \t]")


def calendar_text(content: str) -> str:
    """A calendar part with its folded lines joined (a long line is continued on the next one
    after a space, which would otherwise cut a link or a sentence in two)."""
    return _FOLD.sub("", content)


MIN_TEXT_BESIDE_IMAGE = 200       # characters of readable text; below this an image is the message
_IMG_TAG = re.compile(r"<img\b", re.I)


def image_without_text(msg: EmailMessage) -> bool:
    """True if the mail shows an image and has almost no text of its own.

    Text inside an image is not read by any rule or by the model. A mail whose message is the
    image can therefore not be judged, and the verifier does not let it be closed as benign.
    """
    attachments: list[Attachment] = []
    texts: list = []
    _walk(msg, 0, attachments, texts)
    image, readable = any(a.content_type.startswith("image/") for a in attachments), 0
    for part in texts:
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        if part.get_content_type() == "text/html":
            image = image or bool(_IMG_TAG.search(content))
            content = html_view(content).text
        readable += len(content.strip())
    return image and readable < MIN_TEXT_BESIDE_IMAGE


# Reported to the analyst but not enough on its own to call the file dangerous.
_NOT_DANGEROUS_ALONE = {"encrypted_archive"}


def check_attachments(msg: EmailMessage) -> dict:
    items = []
    for att in attachment_parts(msg):
        why = inspect_bytes(att.filename, att.data) + list(att.why)
        items.append({
            "filename": att.filename[:120],
            "content_type": att.content_type,
            "dangerous": any(w not in _NOT_DANGEROUS_ALONE for w in why),
            "why": why,
        })
    return {
        "attachment_count": len(items),
        "dangerous_attachment": any(i["dangerous"] for i in items),
        "attachments": items,
    }
