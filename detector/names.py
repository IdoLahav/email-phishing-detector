"""Recognize known organizations and names that imitate them. Used by the link check and the sender check."""
import ipaddress
import json
import re
import unicodedata
from pathlib import Path

import tldextract

# An empty list of suffix URLs makes tldextract use its built-in list, without the network.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())
DATA_DIR = Path(__file__).parent.parent / "data"
# Digits and Cyrillic letters that look like Latin letters.
LOOK_ALIKES = str.maketrans("01аеорсухіјѕԁһӏкԛԝ", "olaeopcyxijsdhlkqw")
# Names shorter than this are one letter away from too many ordinary words.
MIN_NEAR_LENGTH = 7
IP_NUMBER = re.compile(r"0x[0-9a-f]+|[0-9]+")


def registered_domain(host: str) -> str:
    """Return the domain that someone registered, for example "a.b.co.il" -> "b.co.il"."""
    host = host.lower()
    return extract_domain(host).top_domain_under_public_suffix or host


def skeleton(word: str) -> str:
    """Rewrite a word so that words that look the same become equal, for example "paypa1"."""
    return word.lower().translate(LOOK_ALIKES).replace("rn", "m")


def one_letter_removed(word: str) -> set[str]:
    """Return the word itself and every way of deleting one letter from it."""
    return {word} | {word[:i] + word[i + 1:] for i in range(len(word))}


def is_one_edit(first: str, second: str) -> bool:
    """Tell whether one added, removed or replaced letter turns the first word into the second."""
    if first == second or abs(len(first) - len(second)) > 1:
        return False
    i = 0
    while i < min(len(first), len(second)) and first[i] == second[i]:
        i += 1
    return (first[i + 1:] == second[i + 1:]  # replaced
            or first[i + 1:] == second[i:]  # the first word has an extra letter
            or first[i:] == second[i + 1:])  # the second word has an extra letter


class NameIndex:
    """Well known names, arranged so that a look-alike is found quickly even in a long list."""

    def __init__(self, names: dict[str, str]):
        """Take a dict of name -> owner of the name."""
        self.owners = {skeleton(name): owner for name, owner in names.items()}
        self.longest = max(map(len, self.owners), default=0)
        # Two words that are one letter apart share a form with at most one letter removed.
        self.shortened = {}
        for name in self.owners:
            if len(name) >= MIN_NEAR_LENGTH:
                for form in one_letter_removed(name):
                    self.shortened.setdefault(form, []).append(name)

    def find(self, word: str) -> str | None:
        """Return the owner of the name that the word copies or nearly copies, or None."""
        word = skeleton(word)
        if word in self.owners:
            return self.owners[word]
        if len(word) > self.longest + 1:  # too long to be one letter away
            return None
        for form in sorted(one_letter_removed(word)):
            for name in self.shortened.get(form, []):
                if is_one_edit(word, name):
                    return self.owners[name]
        return None


def compact(name: str) -> str:
    """Write a name the way it appears in a domain, for example "Bank Leumi" -> "bankleumi"."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def load_popular(path: Path) -> tuple[set[str], NameIndex]:
    """Read the popular domains, one on each line. Without the file both results are empty."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    domains = {line.strip().lower() for line in lines if line.strip()}
    names = {}
    for domain in sorted(domains):
        name = extract_domain(domain).domain.replace("-", "")
        if len(name) >= MIN_NEAR_LENGTH:
            names[name] = domain
    return domains, NameIndex(names)


ORGS = json.loads((DATA_DIR / "known_orgs.json").read_text(encoding="utf-8"))
ORG_DOMAINS = {domain: org["name"] for org in ORGS for domain in org["domains"]}  # domain -> owner
# Hebrew names are left out here: some of them are ordinary words inside a domain.
ORG_NAMES = NameIndex({compact(name): org["name"]
                       for org in ORGS for name in [org["name"], *org["aliases"]] if name.isascii()})
# For names written in text: every name and alias, including Hebrew, without spaces.
ORG_NAMES_IN_TEXT = {"".join(skeleton(word) for word in re.findall(r"\w+", name)): org["name"]
                     for org in ORGS for name in [org["name"], *org["aliases"]]}
LONGEST_ORG_NAME = max(map(len, ORG_NAMES_IN_TEXT))
POPULAR = load_popular(DATA_DIR / "popular_domains.txt")


def decode_label(label: str) -> str:
    """Turn one "xn--" part of a host name back into the letters that the reader sees."""
    if not label.startswith("xn--") or len(label) > 63:  # real parts have at most 63 characters
        return label
    try:
        return label[4:].encode("ascii").decode("punycode").lower()
    except (ValueError, OverflowError):  # not a valid encoding
        return label


def decode_host(host: str) -> str:
    """Decode every part of a host name."""
    return ".".join(decode_label(label) for label in host.lower().split("."))


def is_ip_address(host: str) -> bool:
    """Tell whether a host is a number address and not a name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept forms such as "3221225994" or "0xC0.0.2.10".
        parts = host.lower().split(".")
        return len(parts) <= 4 and all(IP_NUMBER.fullmatch(part) for part in parts)


def find_name_in_host(host: str) -> str | None:
    """Find an organization name that stands as a whole part between dots or hyphens."""
    words = [skeleton(word) for word in re.split(r"[.-]", host)]
    pairs = [first + second for first, second in zip(words, words[1:])]  # "israel-post"
    for word in pairs + words:
        if word in ORG_NAMES.owners:
            return ORG_NAMES.owners[word]
    return None


def find_impersonated_org(host: str) -> str | None:
    """Return the organization or popular domain that a host pretends to be, or None."""
    host = host.lower().rstrip(".")
    domain = registered_domain(host)
    if domain in ORG_DOMAINS or is_ip_address(host):
        return None
    decoded = decode_host(host)
    parts = extract_domain(decoded)
    name = parts.domain.replace("-", "")
    popular_domains, popular_names = POPULAR
    is_popular = domain in popular_domains  # a popular domain is not a copy of another one
    # The ending is left out: only the owner of a name can register an ending such as ".google".
    return ((None if is_popular else ORG_NAMES.find(name))
            or find_name_in_host(decoded.removesuffix(parts.suffix))
            or (None if is_popular else popular_names.find(name)))


def has_mixed_letters(host: str) -> bool:
    """Tell whether one word of a host mixes Latin letters with look-alike alphabets."""
    for word in re.split(r"[.-]", decode_host(host)):
        alphabets = {unicodedata.name(letter, "").split(" ")[0] for letter in word}
        if "LATIN" in alphabets and alphabets & {"CYRILLIC", "GREEK"}:
            return True
    return False


def readable(host: str) -> str:
    """Prepare a host name for a reason text: decoded, printable and not too long."""
    decoded = decode_host(host)
    shown = decoded if len(decoded) <= 80 else "..." + decoded[-80:]  # the end matters most
    shown = "".join(letter if letter.isprintable() else "?" for letter in shown)
    return shown if decoded.isascii() else shown + " (contains non-English letters)"
