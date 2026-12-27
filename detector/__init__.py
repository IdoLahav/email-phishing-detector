"""Phishing email detector: analyze() reads an email, runs every check and returns a Result."""
import logging
from collections.abc import Callable
from dataclasses import asdict, dataclass

from detector import sender
from detector.attachments import check_attachments
from detector.headers import one_line, readable_body
from detector.links import check_links
from detector.parsing import Email, parse_email
from detector.scoring import Signal, advice_for, name_attack, score_signals, verdict_for
from detector.wording import check_wording

NEW_DOMAIN_DAYS = 30
CHECKS = {
    "Sender": sender.check_sender,  # first, so that a deception in both the sender and a link counts as the sender's
    "Links": check_links,
    "Wording": check_wording,
    "Attachments": check_attachments,
}


@dataclass
class Result:
    """What the detector concluded about one email."""
    score: int
    verdict: str
    attack: str | None
    advice: str
    signals: list[Signal]
    not_checked: list[str]
    sender: str
    sender_address: str
    subject: str
    body: str  # the message as a reader sees it

    def to_dict(self) -> dict:
        """Return the result as simple values that can be saved or sent to a web page."""
        signals = [{"id": signal.id, "category": signal.category, "points": signal.points, "reason": signal.reason}
                   for signal in self.signals]
        return {**asdict(self), "signals": signals}


def check_domain_age(email: Email) -> list[Signal] | None:
    """Check whether the sender's domain is new. Return None if its age is unknown."""
    domain = sender.address_domain(email.sender_address)
    age = sender.domain_age_days(domain) if domain else None
    if age is None:
        return None
    if age > NEW_DOMAIN_DAYS:
        return []
    return [Signal("sender_new_domain", "sender", f"The sender's domain was registered only {age} days ago.")]


def check_history(email: Email, flagged_before: Callable[[str], bool]) -> list[Signal]:
    """Check whether an earlier email from the same address was suspicious."""
    address = one_line(email.sender_address.lower())
    if not address or not flagged_before(address):
        return []
    return [Signal("sender_flagged_before", "sender", "An earlier email from this address was found suspicious.")]


def missing_parts(email: Email) -> list[str]:
    """Return the checks that cannot be done because the email lacks what they need."""
    missing = []
    if not email.sender_address:
        missing.append("Sender")
    if "dmarc=" not in "".join(email.auth_results.lower().split()):
        missing.append("Sender authentication")
    if not email.has_headers:
        missing.append("Attachments")
    return missing


def analyze(raw: bytes, network: bool = True, flagged_before: Callable[[str], bool] | None = None) -> Result:
    """Run every check on an email file. Only the domain age check uses the network."""
    email = parse_email(raw)
    checks = dict(CHECKS)
    checks["Domain age"] = check_domain_age if network else lambda email: None
    if flagged_before:
        checks["Sender history"] = lambda email: check_history(email, flagged_before)
    signals, not_checked = [], missing_parts(email)
    for name, check in checks.items():
        try:
            found = check(email)
        except Exception as error:  # one broken check must not stop the others
            logging.getLogger(__name__).warning("%s check failed: %s", name, type(error).__name__)
            found = None
        if found is None and name not in not_checked:
            not_checked.append(name)
        signals += found or []
    score, counted = score_signals(signals)
    attack = name_attack(signals)
    shown_sender = f"{email.sender_name} <{email.sender_address}>" if email.sender_name else email.sender_address
    return Result(score, verdict_for(score), attack, advice_for(score, attack), counted, not_checked,
                  one_line(shown_sender), one_line(email.sender_address.lower()), one_line(email.subject),
                  readable_body(email.shown))
