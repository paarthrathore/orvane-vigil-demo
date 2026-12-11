"""Deterministic fraud rules for the Orvane Bank security backend (fictional demo).

No AI model is used here, so the same input always gives the same answer.
Each event is one thing the backend saw: a line on a phone call, a spoken sentence, an SMS or
WhatsApp message, or something the customer typed to support.

Levels only go up during a session: green -> yellow -> red. `frozen` means the bank has stopped
all money-moving actions because the customer appears to have shared an OTP, PIN, CVV or installed
a remote-access app.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CALL_LAYER = {"call", "voice"}
TEXT_LAYER = {"sms", "whatsapp"}

NUM_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
    # Hinglish digit words
    "shunya": "0", "ek": "1", "do": "2", "teen": "3", "char": "4", "chaar": "4", "paanch": "5",
    "panch": "5", "chhe": "6", "chhah": "6", "saat": "7", "aath": "8", "nau": "9",
}

# Words for credentials the customer must never share.
TERM = (
    r"(?:\botp\b|\bo\.?t\.?p\b|one[\s-]?time[\s-]?(?:password|pin|code)|verification\s+code|security\s+code"
    r"|authentication\s+code|\bpasscode\b|\bm-?pin\b|\bupi[\s-]?pin\b|\b(?:atm|card|debit|credit)\s+pin\b"
    r"|\bpin\b|\bcvv\b|\bcard\s+number\b|\bpassword\b|ओटीपी|पिन)"
)
TERM_RE = re.compile(TERM, re.I)
ADVISORY_RE = re.compile(r"(never|do not|don't|dont|do n't|not to)\s+(share|tell|give|reveal|disclose)|will never ask|नहीं बताना|कभी शेयर", re.I)
REQUEST_RE = re.compile(
    r"(?:share|tell|read|give|send|provide|forward|say|enter|bata(?:o|iye)?|bolo|de\s?do|dijiye|btao|batana)\b.{0,45}?" + TERM
    + r"|" + TERM + r".{0,35}?\b(?:share|read\s?out|tell|give|send|bata(?:o|iye)?|bolo|de\s?do|dijiye)\b"
    + r"|what\s+is\s+(?:the|your)\s+" + TERM + r"|" + TERM + r".{0,25}?\b(?:just\s+)?(?:came|arrived|received|aaya)\b",
    re.I,
)
SHARED_RE = re.compile(
    r"\b(?:i|we|maine|humne|mene)\b[^.?!]{0,30}?\b(?:have\s+|had\s+|already\s+|just\s+)?"
    r"(?:shared|gave|given|told|sent|read|provided|forwarded|said|bata\s?diya|de\s?diya|bol\s?diya|bhej\s?diya|share\s?kar\s?diya)\b[^.?!]{0,45}?" + TERM
    + r"|" + TERM + r"[^.?!]{0,30}?\b(?:bata|de|bol|bhej|share\s?kar)\s?(?:diya|di|dia)\b"
    + r"|\b(?:he|she|they|caller|someone|scammer|fraudster|usne|unhe)\b[^.?!]{0,20}?\b(?:has|have|got|knows|ke\s?paas)\b[^.?!]{0,15}?\b(?:my|mera|meri)\b[^.?!]{0,10}?" + TERM
    + r"|\b(?:gave|told|sent|shared)\s+(?:him|her|them|it|the\s+(?:caller|man|person))\b[^.?!]{0,25}?" + TERM,
    re.I,
)
REMOTE_INSTALLED_RE = re.compile(
    r"\b(?:i|maine|we)\b[^.?!]{0,25}?\b(?:installed|downloaded|opened|started|enabled|install\s?kar)\b[^.?!]{0,30}?\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s?shar\w*|remote\s+\w+)",
    re.I,
)
AMOUNT_HINT_RE = re.compile(r"₹|\brs\.?\b|\brupees?\b|\bthousand\b|\blakh\b|\bcrore\b|\bamount\b|\btransfer\b|\bsend\b", re.I)
URL_RE = re.compile(r"(?:https?://|www\.)[^\s]+|\b[\w.-]+\.(?:in|com|co|xyz|top|click|link|app)/[^\s]*", re.I)

# (regex, label, scam_type, high_severity)
PATTERNS = [
    (r"digital\s+arrest|arrest\s+warrant|warrant\s+(?:has|is)|narcotics|\bncb\b|\bcbi\b|money\s+laundering|supreme\s+court|cyber\s?(?:crime|cell)|case[\s_-]?file|\bndps\b",
     "claims to be an officer or talks of an arrest", "digital_arrest", True),
    (r"safe\s+account|secure\s+account|rbi\s+account|verification\s+account|prove\s+your\s+innocence|return(?:ed)?\s+after\s+verification",
     "asks you to move money to a safe or verification account", "digital_arrest", True),
    (r"do\s+not\s+tell\s+anyone|don'?t\s+tell\s+anyone|tell\s+no\s+one|not\s+even\s+your\s+family|stay\s+on\s+(?:the\s+)?(?:call|line)|do\s+not\s+hang\s+up|do\s+not\s+(?:disclose|share)\s+this|keep\s+this\s+(?:secret|confidential)",
     "asks you to keep it secret or stay on the call", "digital_arrest", True),
    (r"anydesk|teamviewer|quick\s?support|rustdesk|screen[\s-]?shar\w*|remote\s+(?:access|support)|nine[\s-]?digit\s+code|9[\s-]?digit\s+code",
     "asks for a remote-access or screen-sharing app", "remote_access", True),
    (r"\bkyc\b|account\s+(?:will\s+be\s+)?(?:blocked|suspended|closed)|\bexpire[sd]?\b",
     "account-block or KYC pressure", "kyc_phishing", False),
    (r"scan\b.{0,25}\b(?:receive|get\s+(?:the\s+)?money|payment)|collect\s+request|enter\s+(?:your\s+)?(?:upi\s+)?pin\s+to\s+receive|qr\s+(?:code\s+)?to\s+receive",
     "asks you to scan or approve something to receive money", "fake_collect", False),
    (r"\brefund\b|customer\s+care|cancel(?:l?ed)?\s+(?:the\s+)?(?:charge|transaction|payment|order)",
     "refund or customer-care pretext", "refund_scam", False),
    (r"\.apk\b|install\s+the\s+app|click\s+(?:the\s+)?link|payment\s+link",
     "asks you to install an app or open a link", "malicious_link", False),
]
PATTERNS_C = [(re.compile(p, re.I), label, st, high) for p, label, st, high in PATTERNS]


def digit_runs(text: str) -> list[str]:
    """Return runs of spoken or typed digits of length 4 to 9, e.g. 'four eight two nine one three' -> '482913'."""
    toks = re.findall(r"[a-z]+|\d+", text.lower())
    runs, cur, in_run = [], "", False
    for t in toks:
        if t.isdigit():
            cur += t
            in_run = True
        elif t in NUM_WORDS and (in_run or True):
            cur += NUM_WORDS[t]
            in_run = True
        else:
            if 4 <= len(cur) <= 9:
                runs.append(cur)
            cur, in_run = "", False
    if 4 <= len(cur) <= 9:
        runs.append(cur)
    # A run made of one or two ordinary words ("do", "one") is not a code: require at least 4 digits, already ensured.
    return runs


@dataclass
class Event:
    channel: str            # call | voice | sms | whatsapp | chat
    speaker: str            # caller | user | bank | unknown
    text: str


@dataclass
class Change:
    escalated: bool = False
    froze: bool = False
    spoke: str = ""         # what the voice agent should say, without any digits


@dataclass
class RiskState:
    level: str = "green"
    frozen: bool = False
    scam_type: str = "none"
    reasons: list = field(default_factory=list)
    layers: set = field(default_factory=set)       # voice, text
    labels: set = field(default_factory=set)
    high: set = field(default_factory=set)
    otp_context: bool = False
    known_otps: set = field(default_factory=set)
    freeze_reason: str = ""

    # ---- helpers -------------------------------------------------------------
    def _add_reason(self, r: str) -> None:
        if r not in self.reasons:
            self.reasons.insert(0, r)
            del self.reasons[4:]

    def _recompute(self) -> bool:
        order = {"green": 0, "yellow": 1, "red": 2}
        new = self.level
        if self.layers or self.labels or self.reasons:
            new = max(new, "yellow", key=order.get)
        if len(self.layers) >= 2 or len(self.high) >= 2 or self.frozen:
            new = "red"
        up = order[new] > order[self.level]
        self.level = new
        return up

    def to_payload(self) -> dict:
        return {
            "level": self.level,
            "frozen": self.frozen,
            "scam_type": self.scam_type,
            "reasons": self.reasons[:4],
            "layers": sorted(self.layers),
            "freeze_reason": self.freeze_reason,
        }

    # ---- main entry ----------------------------------------------------------
    def apply(self, ev: Event) -> Change:
        ch = Change()
        text = (ev.text or "").strip()
        if not text:
            return ch
        layer = "voice" if ev.channel in CALL_LAYER else "text" if ev.channel in TEXT_LAYER else None
        had_term = bool(TERM_RE.search(text))
        advisory = bool(ADVISORY_RE.search(text)) and had_term and not URL_RE.search(text)
        runs = digit_runs(text)

        # 1) A real OTP message from the bank: remember the code, raise no alarm.
        if ev.speaker == "bank" and ev.channel in TEXT_LAYER and had_term and runs:
            self.known_otps.update(runs)
            self.otp_context = True
            return ch

        flagged_before = (self.level, self.frozen)

        # 2) Customer has shared a code, a PIN or a card detail: freeze.
        shared = False
        if ev.speaker in ("user", "unknown") or ev.channel == "chat":
            if SHARED_RE.search(text):
                shared = True
            elif had_term and runs and not advisory:
                shared = True                                   # "my PIN is 4 8 2 9"
            elif runs and (self.otp_context or self.known_otps) and not (AMOUNT_HINT_RE.search(text) and not had_term):
                shared = True                                   # said digits after a code was requested or delivered
            elif any(r in self.known_otps for r in runs):
                shared = True
        if REMOTE_INSTALLED_RE.search(text) and (ev.speaker in ("user", "unknown") or ev.channel == "chat"):
            self.layers.add(layer or "voice")
            self.high.add("remote_access")
            self.scam_type = "remote_access"
            self._add_reason("You installed a remote-access app while on a suspicious call")
            shared = True
            self.freeze_reason = self.freeze_reason or "remote-access app installed"
        if shared and not self.frozen:
            self.frozen = True
            self.layers.add(layer or "voice")
            if self.scam_type == "none":
                self.scam_type = "otp_sharing"
            self.freeze_reason = self.freeze_reason or "a one-time code or PIN was shared"
            self._add_reason("A one-time code or PIN appears to have been shared")
            ch.froze = True

        # 3) Someone asks for an OTP / PIN / CVV.
        if had_term and REQUEST_RE.search(text) and not advisory and ev.speaker != "user" and not shared:
            self.otp_context = True
            self.scam_type = "otp_sharing" if self.scam_type == "none" else self.scam_type
            self.layers.add(layer or "voice")
            self._add_reason("Someone is asking for your OTP or PIN")

        # 4) Links and files in messages.
        if ev.channel in TEXT_LAYER:
            for u in URL_RE.findall(text):
                if "orvanebank.in" not in u.lower():
                    self.layers.add("text")
                    self.labels.add("link")
                    if self.scam_type == "none":
                        self.scam_type = "malicious_link"
                    self._add_reason("A message has a link that is not from orvanebank.in")
                    break
            if re.search(r"\.apk\b", text, re.I):
                self.layers.add("text")
                self.high.add("apk")
                self.scam_type = "malicious_link"
                self._add_reason("A message asks you to install an APK file")

        # 5) Scam wording, only from someone other than the customer.
        if ev.speaker != "user" and not advisory:
            for rx, label, st, high in PATTERNS_C:
                if rx.search(text):
                    self.layers.add(layer or "voice")
                    self.labels.add(label)
                    if high:
                        self.high.add(label)
                    if high or self.scam_type == "none":
                        self.scam_type = st
                    self._add_reason(label[0].upper() + label[1:])

        up = self._recompute()
        ch.escalated = up or (flagged_before != (self.level, self.frozen))
        if ch.froze:
            ch.spoke = ("Tell the customer calmly that the bank has paused payments because a code may have been shared, "
                        "that they should not share anything else, and should call the bank on its official number. Do not say any digits.")
        elif ch.escalated and self.level == "red":
            ch.spoke = "Warn the customer in one calm sentence that this looks like a scam and payments are paused. Do not say any digits."
        elif ch.escalated and self.level == "yellow":
            ch.spoke = "Warn the customer in one calm sentence never to share an OTP, PIN or card details, and to be careful with links. Do not say any digits."
        return ch

    def merge_llm(self, level: str, source: str, scam_type: str, reasons: str) -> Change:
        """Fold in the AI model's own judgement. An AI judgement alone can reach yellow, never red."""
        ch = Change()
        if level in ("yellow", "red"):
            layer = "text" if source == "text" else "voice" if source == "voice" else None
            if layer:
                self.layers.add(layer)
            if scam_type and scam_type != "none" and self.scam_type == "none":
                self.scam_type = scam_type
            if reasons:
                self._add_reason(reasons[:160])
            before = self.level
            if self.level == "green":
                self.level = "yellow"
            ch.escalated = before != self.level
            self._recompute()
        return ch


def freeze_for_test(state: RiskState, reason: str) -> None:
    state.frozen = True
    state.freeze_reason = reason
    state._add_reason(reason)
    state._recompute()
