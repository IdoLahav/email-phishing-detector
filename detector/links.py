"""Check 1: suspicious links."""

from detector.headers import remove_invisible
from detector.names import (ORG_DOMAINS, decode_host, extract_domain, find_impersonated_org, has_mixed_letters,
                            is_ip_address, readable, registered_domain)
from detector.parsing import Email, Link, make_link, split_url, trim_url
from detector.scoring import Signal

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "rb.gy", "t.ly", "shorturl.at", "tiny.cc", "lnkd.in"}
# Anyone can put up a page here within minutes and without paying. A real company uses its own site.
FREE_HOSTING = {"000webhostapp.com", "backblazeb2.com", "blogspot.com", "cloudflare-ipfs.com", "dweb.link",
                "firebaseapp.com", "github.io", "glitch.me", "herokuapp.com", "ipfs.io", "netlify.app",
                "ngrok-free.app", "ngrok.io", "pages.dev", "r2.dev", "replit.app", "surge.sh", "trycloudflare.com",
                "vercel.app", "w3s.link", "web.app", "webflow.io", "weebly.com", "weeblysite.com", "wixsite.com",
                "workers.dev"}
# Newsletter services rewrite every link so that they can count clicks.
TRACKING_SERVICES = {"list-manage.com", "sendgrid.net", "mandrillapp.com", "hubspotlinks.com",
                     "klclick.com", "rs6.net"}
UNUSUAL_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "click", "buzz", "rest", "cam",
                "monster", "sbs", "cfd", "cyou", "zip", "mov"}
FILE_ENDINGS = {"md", "mov", "py", "sh", "zip"}  # file name endings that are also domain endings
# Characters that may surround an address written in the text of a link.
WRAPPING = " .,;:!?\"'`(){}<>\u00ab\u00bb\u2018\u2019\u201a\u201c\u201d\u201e\u2039\u203a\u05f3\u05f4\uff02\uff07"


def host_in_link_text(text: str) -> str | None:
    """Return the host that the text of a link shows, or None if it does not name a site."""
    # Quotes, brackets and punctuation around the address are not part of it.
    text = trim_url(remove_invisible(text).strip(WRAPPING + "[")).strip(WRAPPING)
    if not text or " " in text:
        return None
    has_scheme = text.lower().startswith(("http://", "https://"))
    if not has_scheme and "@" in text:  # an email address, not a site
        return None
    link = make_link(text if has_scheme else "//" + text)
    if not link:
        return None
    parts = extract_domain(link.host)
    looks_like_file = not has_scheme and "/" not in text and not text.lower().startswith("www.")
    # A name is needed before the ending: "here" alone is a domain ending, but also just a word.
    if not parts.domain or not parts.suffix or (looks_like_file and parts.suffix in FILE_ENDINGS):
        return None
    return link.host


def shown_other_domain(link: Link) -> str | None:
    """Return the domain that the link's text shows, if the link really opens a different one."""
    text_host = host_in_link_text(link.text)
    if not text_host:
        return None
    shown = registered_domain(decode_host(text_host))
    opened = registered_domain(decode_host(link.host))
    owner = ORG_DOMAINS.get(shown)
    if shown == opened or (owner and owner == ORG_DOMAINS.get(opened)):
        return None
    if opened in TRACKING_SERVICES and not owner:  # a known organization is never excused
        return None
    return shown


def link_signals(link: Link) -> list[Signal]:
    """Return every suspicious sign of one link."""
    signals = []

    def add(signal_id: str, reason: str, key: str = ""):
        """Add one sign to the list."""
        signals.append(Signal(signal_id, "links", reason, key))

    domain = registered_domain(link.host)
    shown = readable(domain)
    parts = split_url(link.url)
    other = shown_other_domain(link)
    if other:
        add("link_text_mismatch", f"A link shows {readable(other)} but opens {shown}.")
    org = find_impersonated_org(link.host)
    if org:
        add("link_impersonation", f"A link goes to {shown}, which does not belong to {org} "
            f"but has an address made to look like it.", f"org:{org}")
    elif has_mixed_letters(link.host):
        add("link_mixed_letters", f"A link goes to {shown}, which mixes letters from different alphabets.", f"mixed:{shown}")
    if is_ip_address(link.host):
        add("link_ip", f"A link goes to the number address {shown} instead of a named site.")
    elif link.host.rsplit(".", 1)[-1] in UNUSUAL_TLDS:
        add("link_unusual_tld", f"A link goes to {shown}, which has an unusual ending.")
    if "@" in parts.netloc:
        add("link_at_sign", f'A link uses "@" to hide that it really goes to {shown}.')
    if domain in FREE_HOSTING:
        add("link_free_hosting", f"A link goes to {shown}, where anyone can put up a page for free.")
    if domain in SHORTENERS:
        add("link_shortener", f"A link uses the shortener {shown}, which hides where it leads.")
    if parts.scheme == "http" and not signals:  # not worth adding to a stronger sign
        add("link_http", f"A link to {shown} is not encrypted.")
    return signals


def check_links(email: Email) -> list[Signal]:
    """Check all links, reporting each deception once however many links repeat it."""
    found = {}
    for link in dict.fromkeys(email.links):  # each different link once
        for signal in link_signals(link):
            found.setdefault((signal.id, signal.key), signal)
    return list(found.values())
