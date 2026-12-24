"""The signs that the checks can find, and how many points each one adds to the score."""
from dataclasses import dataclass, field

# How much each sign adds to the score.
POINTS = {
    "link_text_mismatch": 35,
    "link_impersonation": 35,
    "link_mixed_letters": 35,
    "link_ip": 35,
    "link_at_sign": 35,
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
    category: str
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
