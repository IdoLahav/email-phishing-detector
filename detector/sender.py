"""Check 2: a spoofed sender."""
import functools
import json
import re
import threading
import unicodedata
from concurrent.futures import Future
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.request import Request, urlopen

from detector.headers import remove_invisible
from detector.names import (LONGEST_ORG_NAME, ORG_DOMAINS, ORG_NAMES_IN_TEXT, extract_domain, find_impersonated_org,
                            has_mixed_letters, is_ip_address, readable, registered_domain, skeleton)
from detector.parsing import Email, normalize_host
from detector.scoring import Signal
from detector.wording import word_forms

FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
             "me.com", "mac.com", "yahoo.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com",
             "walla.co.il"}
# Words that say nothing about who the sender is.
GENERIC_WORDS = {"support", "team", "service", "info", "customer", "account", "security", "noreply"}
MAX_NAME_WORDS = 50  # no real name is longer, and comparing thousands of words is slow
EMAIL_ADDRESS = re.compile(r"[^\s@<>\"']{1,64}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)", re.IGNORECASE)
SITE_NAME = re.compile(r"(?<![a-z0-9.-])[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+", re.IGNORECASE)
DMARC_FAIL = re.compile(r"\bdmarc\s*=\s*fail\b", re.IGNORECASE)
LOOKUP_SECONDS = 5  # the longest time that a scan waits for the age of a domain
shared_dates = None  # cloud.py puts here a cache that all the servers share
DOMAIN_NAME = re.compile(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}", re.IGNORECASE)


def clean_name(name: str) -> str:
    """Rewrite a display name the way a reader sees it, without invisible characters."""
    return unicodedata.normalize("NFKC", remove_invisible(name))


def find_org_in_name(name: str) -> str | None:
    """Return the organization that a display name mentions, or None."""
    text = EMAIL_ADDRESS.sub(" ", clean_name(name))  # an address in the name is checked separately
    words = re.findall(r"[^\W_]+", text)
    for start in range(len(words)):
        for joined in word_forms(words[start]):
            for next_word in [*words[start + 1:start + 1 + LONGEST_ORG_NAME], ""]:  # also finds "Pay Pal"
                if joined in ORG_NAMES_IN_TEXT:
                    return ORG_NAMES_IN_TEXT[joined]
                joined += skeleton(next_word)
                if len(joined) > LONGEST_ORG_NAME:
                    break
    return None


def impersonation_signals(name: str, domain: str) -> list[Signal]:
    """Find a known organization that the sender's name or domain pretends to be."""
    shown = readable(domain) or "no address"
    signals = {}
    org = find_org_in_name(name)
    # Anyone can open a mailbox at a free service, so it proves nothing about the sender.
    if org and (domain in FREE_MAIL or ORG_DOMAINS.get(domain) != org):
        signals[org] = Signal("sender_impersonation", "sender",
                              f"The sender's name mentions {org}, but the email comes from {shown}.", f"org:{org}")
    org = find_impersonated_org(domain) if domain else None
    if org and org not in signals:
        signals[org] = Signal("sender_impersonation", "sender",
                              f"The sender's domain {shown} looks like {org} but is not on our list of its sites.", f"org:{org}")
    return list(signals.values())


def name_words(name: str) -> list[str]:
    """Return the words of a display name that can identify the sender."""
    plain = unicodedata.normalize("NFKD", clean_name(name)).encode("ascii", "ignore").decode().lower()
    words = [word for word in re.findall(r"[a-z]{4,}", plain) if word not in GENERIC_WORDS]
    return words[:MAX_NAME_WORDS]


def sites_in_name(name: str) -> list[str]:
    """Return the domains that a display name shows, as "a@site.com" or as "site.com"."""
    name = clean_name(name)
    sites = [match.group(1) for match in EMAIL_ADDRESS.finditer(name)]
    for site in SITE_NAME.findall(EMAIL_ADDRESS.sub(" ", name))[:MAX_NAME_WORDS]:
        parts = extract_domain(site.lower())
        is_person = len(parts.suffix) == 2 and site.istitle()  # such as "Wei.Li"
        if len(parts.domain) >= 3 and parts.suffix and not is_person:
            sites.append(site)
    return [registered_domain(site) for site in sites]


def other_address_signals(name: str, domain: str) -> list[Signal]:
    """Find an address or a site in the sender's name that is not at the sender's own domain."""
    for other in sites_in_name(name):
        if other != domain and not (domain in ORG_DOMAINS and ORG_DOMAINS[domain] == ORG_DOMAINS.get(other)):
            org = None if other in FREE_MAIL else ORG_DOMAINS.get(other)
            return [Signal("sender_name_has_other_address", "sender",
                           f"The sender's name shows {readable(other)}, "
                           f"but the email comes from {readable(domain) or 'no address'}.", f"org:{org}" if org else "")]
    return []


def name_signals(email: Email, domain: str) -> list[Signal]:
    """Compare the sender's name with the sender's address and with the links."""
    org = ORG_DOMAINS.get(domain)
    if org and org == find_org_in_name(email.sender_name):  # Google writing from youtube.com is fine
        return []
    words = name_words(email.sender_name)
    if not words or any(word in email.sender_address.lower() for word in words):
        return []
    shown = readable(domain) or "no address"
    signals = [Signal("sender_name_not_in_address", "sender",
                      f"The sender's name does not appear in the address, which is at {shown}.")]
    for link_domain in sorted({registered_domain(link.host) for link in email.links}):
        if any(word in link_domain.replace("-", "") for word in words):
            signals.append(Signal("sender_name_matches_links_only", "sender",
                                  f"The sender's name fits the linked site {readable(link_domain)}, "
                                  f"but the email comes from {shown}."))
            break
    return signals


def address_domain(address: str) -> str:
    """Return the registered domain of an email address, or "" if it has none."""
    host = normalize_host(address.rpartition("@")[2]) if "@" in address else None
    return registered_domain(host) if host else ""


def check_sender(email: Email) -> list[Signal]:
    """Check whether the sender really is who the email says."""
    if not email.has_headers:
        return []
    domain = address_domain(email.sender_address)
    signals = impersonation_signals(email.sender_name, domain) + other_address_signals(email.sender_name, domain)
    if not signals:  # otherwise the name is already known to be false
        signals = name_signals(email, domain)
    if has_mixed_letters(domain) and not find_impersonated_org(domain):
        signals.append(Signal("sender_mixed_letters", "sender",
                              f"The sender's domain {readable(domain)} mixes letters from different alphabets.",
                              f"mixed:{readable(domain)}"))
    if DMARC_FAIL.search(email.auth_results):
        signals.append(Signal("sender_dmarc_fail", "sender",
                              f"The receiving mail server could not confirm that the email came from "
                              f"{readable(domain) or 'its sender'} (DMARC failed)."))
    list_addresses = email.mailing_list.lower().split(", ")
    for address in email.reply_to.split(", "):
        reply_domain = address_domain(address)
        if address.lower() in list_addresses:  # replies go back to the list
            continue
        if reply_domain and reply_domain != domain:
            signals.append(Signal("sender_reply_to_differs", "sender",
                                  f"Replies go to {readable(reply_domain)}, not to {readable(domain) or 'the sender'}."))
            break
    return signals


def ask_registry(domain: str) -> datetime:
    """Ask the public registry (RDAP) when a domain was registered. Raises an error if unknown."""
    # The registry of .org refuses the name that Python sends by default.
    request = Request(f"https://rdap.org/domain/{domain}", headers={"User-Agent": "rdap-client/1.0"})
    with urlopen(request, timeout=3) as answer:
        events = json.loads(answer.read(1_000_000))["events"]
    text = next(event["eventDate"] for event in events if event["eventAction"] == "registration")
    date = datetime.fromisoformat(text)
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


ask_registry_once = functools.lru_cache(maxsize=1000)(ask_registry)  # an error is not remembered


def registration_date(domain: str) -> datetime:
    """Return when a domain was registered, from the memory if it is there."""
    if shared_dates is None:
        return ask_registry_once(domain)
    date = shared_dates.get(domain)
    if date is None:
        date = ask_registry(domain)
        shared_dates.set(domain, date)
    return date


def within(seconds: float, function, *arguments):
    """Return the answer of a function, or raise TimeoutError if it takes longer than this."""
    answer = Future()

    def run():
        """Keep the answer or the error for the waiting code."""
        try:
            answer.set_result(function(*arguments))
        except Exception as error:
            answer.set_exception(error)

    threading.Thread(target=run, daemon=True).start()  # a thread that is still waiting does not hold the program open
    return answer.result(seconds)


def domain_age_days(domain: str) -> int | None:
    """Return how many days ago a domain was registered, or None if that is unknown."""
    try:
        domain = domain.encode("idna").decode()
        if not DOMAIN_NAME.fullmatch(domain) or is_ip_address(domain):  # nothing but a plain domain may leave the computer
            return None
        date = within(LOOKUP_SECONDS, registration_date, domain)
        return (datetime.now(timezone.utc) - date).days
    except (OSError, HTTPException, ValueError, LookupError, TypeError, StopIteration, RecursionError):
        return None
