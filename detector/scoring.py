"""The signs that the checks can find, and how many points each one adds to the score."""
from dataclasses import dataclass, field

# How much each sign adds to the score.
POINTS = {
    "link_text_mismatch": 35,
    "link_impersonation": 35,
    "link_mixed_letters": 35,
    "link_ip": 35,
    "link_at_sign": 35,
    "link_free_hosting": 20,
    "link_shortener": 10,
    "link_unusual_tld": 10,
    "link_http": 5,
    "sender_dmarc_fail": 35,
    "sender_name_has_other_address": 35,
    "sender_mixed_letters": 35,
    "sender_impersonation": 35,
    "sender_reply_to_differs": 20,
    "sender_new_domain": 20,
    "sender_flagged_before": 20,
    "sender_name_not_in_address": 10,
    "sender_name_matches_links_only": 10,
    "wording_request": 10,
    "wording_pressure": 10,
    "wording_request_with_pressure": 30,
    "wording_hidden_text": 30,
    "wording_no_name": 10,
    "file_double_extension": 60,
    "file_reversed_name": 60,
    "file_disguised_program": 60,
    "file_runs_code": 35,
    "file_macros": 20,
    "file_html": 20,
    "file_locked_zip": 20,
}


@dataclass
class Signal:
    """One suspicious sign found in the email."""
    id: str
    category: str  # links, sender, wording or attachments
    reason: str
    key: str = ""  # signs about the same deception share a key, so that it is counted once
    tags: set[str] = field(default_factory=set)  # what the text asks for, as in REQUESTS

    def __post_init__(self):
        """Use the id as the key when no key was given."""
        self.key = self.key or self.id

    @property
    def points(self) -> int:
        """Return how much this sign adds to the score."""
        return POINTS[self.id]


SUSPICIOUS_SCORE = 30  # from this score on, the email is worth checking
PHISHING_SCORE = 60  # from this score on, the email is likely phishing
# Signs that someone pretends to be another sender.
IMPERSONATION = {"sender_impersonation", "sender_mixed_letters", "sender_name_has_other_address", "sender_dmarc_fail"}
ADVICE = {
    "Malicious attachment": "Do not open the attached file.",
    "Credential theft": "Do not reply or use any link. Open the site yourself and sign in there.",
    "Payment fraud": "Do not pay. Call the sender on a phone number you already know.",
    "Impersonation": "Do not reply. Contact the organization directly.",
}


def score_signals(signals: list[Signal]) -> tuple[int, list[Signal]]:
    """Return the score, up to 100, and the signs that were counted, strongest first.

    Each kind of sign counts once. Signs with the same key describe the same deception, so they count once too.
    """
    counted, seen = [], set()
    for signal in sorted(signals, key=lambda signal: -signal.points):
        if signal.id not in seen and signal.key not in seen:
            counted.append(signal)
            seen |= {signal.id, signal.key}
    return min(100, sum(signal.points for signal in counted)), counted


def verdict_for(score: int) -> str:
    """Return the conclusion for a score."""
    if score >= PHISHING_SCORE:
        return "Likely phishing"
    return "Suspicious, worth checking" if score >= SUSPICIOUS_SCORE else "No significant suspicion found"


def name_attack(signals: list[Signal]) -> str | None:
    """Return the name of the known attack that the signs fit, or None."""
    ids = {signal.id for signal in signals}
    asks_for = set().union(*(signal.tags for signal in signals))
    strong = {signal.category for signal in signals if signal.points >= 20}
    if any(signal.category == "attachments" and signal.points >= 35 for signal in signals):
        return "Malicious attachment"
    if "credentials" in asks_for and strong & {"sender", "links"}:
        return "Credential theft"
    if "money" in asks_for and ("wording_request_with_pressure" in ids or "sender" in strong):
        return "Payment fraud"
    return "Impersonation" if ids & IMPERSONATION else None


def advice_for(score: int, attack: str | None) -> str:
    """Return what the reader should do."""
    if attack:
        return ADVICE[attack]
    if score >= SUSPICIOUS_SCORE:
        return "Verify with the sender through a channel you already trust."
    return "No action needed, but stay alert."
