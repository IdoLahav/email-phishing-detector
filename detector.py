"""Read an email file and run the phishing checks on it."""
import binascii
import codecs
import email
import email.message
import email.policy
import functools
import ipaddress
import json
import quopri
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.client import HTTPException
from pathlib import Path
from urllib.parse import SplitResult, unquote, unquote_to_bytes, urlsplit
from urllib.request import urlopen

import tldextract

URL_PATTERN = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
# The start of a URL: "https://", then the user and host part, then everything else.
URL_PARTS = re.compile(r"((?:[a-z][a-z0-9+.-]*:)?//)([^/?#]*)(.*)", re.IGNORECASE | re.DOTALL)
# No working host name is this long, and Python gets very slow on a long one.
MAX_HOST_LENGTH = 1000
MAX_HEADER_LENGTH = 100_000  # an email with a longer header is refused
# Characters that browsers skip in a host name although they are not format characters.
SKIPPED_MARKS = {"\u034f", "\u180b", "\u180c", "\u180d", "\u180f",
                 *map(chr, range(0xfe00, 0xfe10)), *map(chr, range(0xe0100, 0xe01f0))}
CONTROL_CHARACTERS = "".join(map(chr, range(33)))  # browsers ignore these around a URL
BLOCK_TAGS = {"br", "p", "div", "li", "tr", "td", "h1", "h2", "h3", "h4", "h5", "h6"}
# An empty list of suffix URLs makes tldextract use its built-in list, without the network.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())

DATA_DIR = Path(__file__).parent / "data"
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
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "rb.gy", "t.ly", "shorturl.at", "tiny.cc", "lnkd.in"}
# Newsletter services rewrite every link so that they can count clicks.
TRACKING_SERVICES = {"list-manage.com", "sendgrid.net", "mandrillapp.com", "hubspotlinks.com",
                     "klclick.com", "rs6.net"}
UNUSUAL_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "click", "buzz", "rest", "cam",
                "monster", "sbs", "cfd", "cyou", "zip", "mov"}
FILE_ENDINGS = {"md", "mov", "py", "sh", "zip"}  # file name endings that are also domain endings
# Digits and Cyrillic letters that look like Latin letters.
LOOK_ALIKES = str.maketrans("01аеорсухіјѕԁһӏкԛԝ", "olaeopcyxijsdhlkqw")
# Names shorter than this are one letter away from too many ordinary words.
MIN_NEAR_LENGTH = 7
# Characters that may surround an address written in the text of a link.
WRAPPING = " .,;:!?\"'`(){}<>\u00ab\u00bb\u2018\u2019\u201a\u201c\u201d\u201e\u2039\u203a\u05f3\u05f4\uff02\uff07"
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
             "me.com", "mac.com", "yahoo.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com",
             "walla.co.il"}
# Words that say nothing about who the sender is.
GENERIC_WORDS = {"support", "team", "service", "info", "customer", "account", "security", "noreply"}
MAX_NAME_WORDS = 50  # no real name is longer, and comparing thousands of words is slow
EMAIL_ADDRESS = re.compile(r"[^\s@<>\"']{1,64}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)", re.IGNORECASE)
# For example =?utf-8?b?UGF5UGFs?= : the charset, "b" or "q" for the kind of code, and the coded text.
ENCODED_WORD = re.compile(r"=\?([^?\s*]{1,40})(?:\*[^?\s]{0,40})?\?([bq])\?([^?]*)\?=", re.IGNORECASE)
# One detail of a header: its name, and its value with or without quotes. It starts at a ";" or at the first
# space of a run (starting at every space would be slow).
PARAMETER = re.compile(r'(?:;|(?<!\s)(?=\s))\s*+([^\s=;"]++)\s*+=\s*+("(?:[^"\\]|\\.)*+"|[^;]*)')
DMARC_FAIL = re.compile(r"\bdmarc\s*=\s*fail\b", re.IGNORECASE)
DOMAIN_NAME = re.compile(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}", re.IGNORECASE)
IP_NUMBER = re.compile(r"0x[0-9a-f]+|[0-9]+")
# What an email may ask for, as (tag, actions, objects). A request is an action close to an object.
# English words also match their plural, and Hebrew words also match with letters such as "ה" and "ל" before them.
# Hebrew words that also have a common innocent meaning appear only with the word after them.
REQUESTS = [
    ("credentials",
     "confirm, verify, validate, update, enter, provide, submit, send, unlock, restore, reactivate, reset, renew, "
     "recover, change, log in, log into, log on, login, sign in, sign into, fill in, fill out, "
     "הזן, הזיני, הזינו, להזין, הזנת, הקלד, הקלידי, הקלידו, להקליד, הקלדת, אשר את, אשרי, אשרו, לאשר, אמת את, אמתי, "
     "אמתו, לאמת, אימות, עדכן, עדכני, עדכנו, לעדכן, עדכון, אפס את, אפסי, אפסו, לאפס, איפוס, מלאו, למלא, "
     "שלח, שלחי, שלחו, לשלוח, התחבר, התחברי, התחברו, להתחבר, התחברות",
     "password, passcode, pin, pin code, account, identity, credential, username, credit card, card number, "
     "card detail, billing, billing detail, bank detail, personal detail, personal information, login detail, "
     "social security, verification code, security code, סיסמה, סיסמא, סיסמת, סיסמתך, סיסמתכם, סיסמאות, חשבון, חשבונך, "
     "חשבונכם, פרטיך, פרטייך, פרטיכם, פרטים שלך, פרטים שלכם, פרטים אישיים, פרטי אשראי, כרטיס אשראי, תעודת זהות, "
     "קוד אימות"),
    ("money",
     "send, transfer, wire, pay, buy, purchase, העבר את, העבירי, העבירו, להעביר, שלם את, שלמי, שלמו, לשלם, "
     "קנה, קני, קנו, לקנות, לרכוש, שלח, שלחי, שלחו, לשלוח",
     "money, fund, payment, gift card, bank account, bitcoin, wire transfer, כסף, "
     "תשלום, חשבון בנק, כרטיס מתנה, כרטיסי מתנה, העברה בנקאית"),
    ("money", "pay, settle, שלם את, שלמי, שלמו, לשלם", "invoice, bill, חשבונית"),
    ("open_file",
     "open, download, run, view, review, פתח, פתחי, פתחו, לפתוח, הורד, הורידי, הורידו, להוריד, הפעל, "
     "הפעילו, להפעיל",
     "attachment, attached, file, document, invoice, macro, קובץ, מסמך, חשבונית, צרופה"),
]
REQUEST_MEANINGS = {"credentials": "give personal details", "money": "send money", "open_file": "open a file"}
# Urgency, threats, secrecy and temptation. "#" stands for any number.
PRESSURE = (
    "urgent, urgently, immediately, asap, as soon as possible, act now, final notice, final warning, last warning, "
    "within # hour, next # hour, within one hour, expire today, will expire, suspended, suspension, will be closed, "
    "will be terminated, will be cancelled, will be canceled, will be locked, will be deleted, has been locked, "
    "has been limited, legal action, lose access, unusual activity, suspicious activity, don't tell, do not tell, "
    "don't mention, do not discuss, keep this confidential, keep it confidential, keep this secret, between us, "
    "you won, you have won, you've won, lottery, claim your, דחוף, דחופה, בדחיפות, מיידי, מיידית, תוך # שעות, "
    "תוך שעה, תוך שעתיים, תוך יממה, התראה אחרונה, הודעה אחרונה, אזהרה אחרונה, ייחסם, תיחסם, ייחסמו, נחסם, "
    "נחסמה, יבוטל, תבוטל, יושעה, הושעה, ייסגר, יינעל, ננעל, פעילות חשודה, פעילות חריגה, צעדים משפטיים, אל תספר, "
    "אל תספרי, אל תספרו, לא לספר, סודיות, יישאר בינינו, זכית, זכיתם"
)
# A phrase soon after one of these is harmless: "we never ask you to send...", "if you notice unusual activity".
HARMLESS_AFTER = {
    "action": "never ask you, not ask you, won't ask you, never request, לא נבקש, לא תתבקש, לא תתבקשו",
    "pressure": "if you notice, if you see any, if you suspect, אם תזהה, אם תזהו, אם תבחין, אם תבחינו",
}
MAX_WORDS_TO_HARMLESS = 3
MAX_WORDS_BETWEEN = 5  # between the action and the object of a request
HEBREW_PREFIXES = "והבלכמש"
WHOLE_WORDS = {"כאשר", "מאשר", "באשר", "מחשבון"}  # here the first letter is not a prefix
SHORT_HOURS = re.compile(r"\b(\d+)(?:h|hrs?|hours?)\b", re.IGNORECASE)  # "24h", "24hrs"
LONG_LIGATURES = str.maketrans("\ufdfa\ufdfb", "  ")  # one such letter becomes 18, which is slow
HEBREW_VOWELS = re.compile("[\u0591-\u05bd\u05bf-\u05c7]")


class InvalidEmail(ValueError):
    """The file is empty or is not an email."""


@dataclass
class Link:
    """A web link found in the email."""
    url: str
    host: str
    text: str = ""


@dataclass
class Attachment:
    """A file attached to the email, kept as bytes and never opened."""
    filename: str
    content_type: str
    data: bytes


@dataclass
class Email:
    """The parts of one email."""
    has_headers: bool
    sender_name: str
    sender_address: str
    reply_to: str
    subject: str
    text: str
    links: list[Link]
    attachments: list[Attachment]
    auth_results: str


def header_text(value: str) -> str:
    """Turn a header exactly as it was received into printable text on one line."""
    text = value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    if len(text) > MAX_HEADER_LENGTH:  # shortening it could hide a link or an attachment
        raise InvalidEmail("The email has a header that is too long.")
    return text.replace("\r", "").replace("\n", "").strip()


class PlainHeaders(email.policy.EmailPolicy):
    """Keep every header as plain text. Python's own header reader is slow and can crash on hostile input."""

    def header_fetch_parse(self, name, value):
        """Return the text of a header. For a header such as Content-Type, only the type itself."""
        text = header_text(value)
        return read_type(text) if name.lower().startswith("content-") else text


class SafeMessage(email.message.EmailMessage):
    """An email message that finds details such as the boundary and the filename with our own code."""

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        """Return one detail of a header. Python calls this to find the boundary, the charset and the filename."""
        for name, value in self.raw_items():
            if name.lower() == header.lower():
                return read_parameters(header_text(value)).get(param, failobj)
        return failobj


class HtmlReader(HTMLParser):
    """Collect the visible text and the links of an HTML page."""

    def __init__(self):
        """Start with nothing collected."""
        super().__init__()
        self.text_pieces = []
        self.text_outside_links = []
        self.anchors = []  # one [href, text pieces] pair for every <a> tag
        self.inside_link = False
        self.inside_code = False

    def handle_starttag(self, tag, attrs):
        """Remember links, hidden code and line breaks."""
        if tag in ("script", "style"):
            self.inside_code = True
        elif tag == "a":
            self.anchors.append([dict(attrs).get("href") or "", []])
            self.inside_link = True
            self.text_outside_links.append(" ")  # keep the text around the link apart
        elif tag in BLOCK_TAGS:
            self.handle_data(" ")

    def handle_endtag(self, tag):
        """Notice where links and hidden code end."""
        if tag in ("script", "style"):
            self.inside_code = False
        elif tag == "a":
            self.inside_link = False
        elif tag in BLOCK_TAGS:
            self.handle_data(" ")

    def handle_data(self, data):
        """Keep text that the reader of the email can see."""
        if self.inside_code:
            return
        self.text_pieces.append(data)
        if self.inside_link:
            self.anchors[-1][1].append(data)
        else:
            self.text_outside_links.append(data)


def clean_spaces(text: str) -> str:
    """Turn every run of spaces and new lines into one space."""
    return " ".join(text.split())


def remove_invisible(text: str) -> str:
    """Remove characters that are not shown, such as a soft hyphen or a zero-width space."""
    return "".join(letter for letter in text
                   if unicodedata.category(letter) != "Cf" and letter not in SKIPPED_MARKS)


def split_url(url: str) -> SplitResult | None:
    """Split a URL into its parts, or return None if it cannot be opened."""
    url = re.sub(r"[\t\r\n]", "", url).strip(CONTROL_CHARACTERS).replace("\\", "/")  # browsers read "\\" as "/"
    match = URL_PARTS.match(url)
    if not match:
        return None
    start, authority, rest = match.groups()
    user, at_sign, host = authority.rpartition("@")
    if len(remove_invisible(unquote(host))) > MAX_HOST_LENGTH:
        return None
    # The user name is replaced: it is not needed, and a very long one would slow urlsplit.
    try:
        return urlsplit(start + ("user@" if at_sign else "") + host + rest)
    except ValueError:
        return None


def normalize_host(host: str) -> str | None:
    """Rewrite a host the way a browser reads it, or return None if a browser would refuse it."""
    host = unicodedata.normalize("NFKC", remove_invisible(unquote(host)))  # NFKC: fullwidth letters
    host = host.replace("\u3002", ".").lower().rstrip(".")  # the Chinese full stop is also a dot
    if set(host) & set("/\\?#@% ") or (":" in host and not is_ip_address(host)):
        return None
    return host or None


def make_link(url: str, text: str = "") -> Link | None:
    """Build a Link, or return None if the URL does not point to a web host."""
    parts = split_url(url)
    if not parts or parts.scheme not in ("http", "https", "") or not parts.hostname:
        return None
    host = normalize_host(parts.hostname)
    return Link(url, host, text) if host else None


def trim_url(url: str) -> str:
    """Remove what follows a URL in a sentence, but keep the "]" that closes an IPv6 address."""
    extra_brackets = url.count("]") - url.count("[")  # counted once, so long input stays fast
    end = len(url)
    while end and (url[end - 1] in ".,;:!?)]}" or unicodedata.category(url[end - 1]) == "Cf"):
        if url[end - 1] == "]":
            if extra_brackets <= 0:
                break
            extra_brackets -= 1
        end -= 1
    return url[:end]


def links_in_text(text: str) -> list[Link]:
    """Find the URLs written in plain text."""
    urls = [trim_url(url) for url in URL_PATTERN.findall(text)]
    return [link for link in map(make_link, urls) if link]


def read_html(html: str) -> tuple[str, list[Link]]:
    """Return the visible text and the links of an HTML page."""
    reader = HtmlReader()
    # "<![" can crash HTMLParser. With a space it is read as a comment, like a browser does.
    reader.feed(html.replace("<![", "<! ["))
    reader.close()
    links = [make_link(href.strip(), clean_spaces("".join(pieces))) for href, pieces in reader.anchors]
    links = [link for link in links if link]
    links += links_in_text("".join(reader.text_outside_links))
    return clean_spaces("".join(reader.text_pieces)), links


def decode_bytes(data: bytes, charset: str) -> str:
    """Turn bytes into text, falling back to UTF-8 when the charset cannot be used."""
    try:
        text = data.decode(charset, errors="replace")
    except (LookupError, ValueError):
        text = data.decode("utf-8", errors="replace")
    return text.encode("utf-8", "replace").decode()  # removes half letters, which cannot be saved or shown


def decode_part(part) -> str:
    """Decode the text of one email part."""
    return decode_bytes(part.get_payload(decode=True) or b"", part.get_content_charset() or "utf-8")


def is_file(part) -> bool:
    """Tell whether the sender marked a part as an attached file."""
    return part.get_content_disposition() == "attachment" or bool(part.get_filename())


def is_body(part) -> bool:
    """Tell whether a part has text that should be read as part of the message."""
    if part.get_content_maintype() == "multipart":  # broken: its parts could not be split
        return True
    is_text = part.get_content_type() in ("text/plain", "text/html")
    return is_text and part.get_content_disposition() != "attachment"


def read_parts(message) -> tuple[str, list[Link], list[Attachment]]:
    """Collect text, links and attachments from all parts, including forwarded emails."""
    texts, links, attachments = [], [], []
    for part in message.walk():
        if part.is_multipart():  # a container: walk() visits what is inside it
            continue
        # A part with a filename can be both a file and body text, so that neither hides the other.
        if is_file(part) or not is_body(part):
            data = part.get_payload(decode=True) or b""
            attachments.append(Attachment(decode_words(part.get_filename() or ""), part.get_content_type(), data))
        if not is_body(part):
            continue
        content = decode_part(part)
        if part.get_content_type() == "text/html":
            text, found = read_html(content)
        else:
            text, found = content, links_in_text(content)
        texts.append(text)
        links += found
    return "\n".join(texts), links, attachments


def find_quoted(text: str) -> list[tuple[int, int | None]]:
    """Find the quoted texts and the (comments), as (start, end). The end is None if it is never closed."""
    found, start, depth = [], None, 0
    for match in re.finditer(r'\\.|["()]', text):  # a letter after a backslash has no special meaning
        mark = match.group()
        if start is None and mark in ('"', "("):
            start, depth = match.start(), 1
        elif start is not None and text[start] == "(" and mark in ("(", ")"):
            depth += 1 if mark == "(" else -1
        elif start is not None and text[start] == '"' and mark == '"':
            depth = 0
        if start is not None and depth == 0:
            found.append((start, match.end()))
            start = None
    return found if start is None else [*found, (start, None)]


def cover(text: str, places: list[tuple[int, int | None]], filler: str = "_") -> str:
    """Replace some places in a text by a filler, so that nothing is found inside them."""
    shown, position = [], 0
    for start, end in places:
        end = len(text) if end is None else end
        shown += [text[position:start], filler * (end - start)]
        position = end
    return "".join(shown) + text[position:]


def remove_comments(text: str) -> str:
    """Remove (comments) from a header, but keep a name such as setup(v2.exe)."""
    return cover(text, [(start, end) for start, end in find_quoted(text)
                        if text[start] == "(" and end and not text[max(start - 1, 0):start].isalnum()], " ")


def read_type(text: str) -> str:
    """Return the first part of a header: "text/html (comment); charset=utf-8" gives "text/html"."""
    first = clean_spaces(remove_comments(text).partition(";")[0])
    return re.split(r"[ (]", first.replace(" /", "/").replace("/ ", "/"))[0]


@functools.lru_cache(maxsize=100)  # Python asks for the same header several times
def read_parameters(text: str) -> dict[str, str]:
    """Read details such as: ; charset=utf-8; filename="a.pdf". A long one can be split into numbered pieces."""
    text = remove_comments(text)
    values, pieces = {}, {}
    for match in PARAMETER.finditer(text):
        name, star, number = match.group(1).lower().partition("*")
        value = match.group(2).strip()
        if value.startswith('"'):
            value = re.sub(r"\\(.)", r"\1", value[1:-1] if len(value) > 1 and value.endswith('"') else value[1:])
        elif name in ("boundary", "charset"):
            value = re.split(r"[\s(]", value)[0]
        if not star:
            values.setdefault(name, value)
        else:  # filename*0*=utf-8''%D7%A9 : the piece number, and a last star if the piece is coded
            digits = number.rstrip("*")[:4]
            position = int(digits) if digits.isdecimal() else 0
            pieces.setdefault(name, []).append((position, not digits or number.endswith("*"), value))
    for name, found in pieces.items():
        found.sort(key=lambda piece: piece[0])
        charset, data = "utf-8", b""
        for index, (_, is_coded, value) in enumerate(found):
            if is_coded and index == 0 and value.count("'") >= 2:
                charset, _, value = value.split("'", 2)
            data += unquote_to_bytes(value) if is_coded else value.encode()
        values[name] = decode_bytes(data, charset or "utf-8")
    return values


def find_addresses(text: str) -> list[re.Match]:
    """Find the email addresses in a text. Group 1 is the address."""
    return [match for match in re.finditer(r'([^\s<>,;"]+)', text) if "@" in match.group(1)]


def decode_words(text: str) -> str:
    """Decode the parts of a header that are written like "=?utf-8?b?UGF5UGFs?="."""
    pieces, end = [], 0  # each piece is [charset, bytes]
    for match in ENCODED_WORD.finditer(text):
        between, end = text[end:match.start()], match.end()
        if between.strip() or not pieces:  # spaces between two encoded parts are not shown
            pieces.append(["utf-8", between.encode()])
        charset, kind, data = match.group(1).lower(), match.group(2).lower(), match.group(3)
        try:
            data = binascii.a2b_base64(data + "==") if kind == "b" else quopri.decodestring(data.encode(), header=True)
        except ValueError:  # damaged: skip it like email programs do, and keep reading
            continue
        if pieces[-1][0] == charset:  # one letter can be split between two parts
            pieces[-1][1] += data
        else:
            pieces.append([charset, data])
    pieces.append(["utf-8", text[end:].encode()])
    return "".join(decode_bytes(data, charset) for charset, data in pieces)


def find_real_address(header: str) -> re.Match | None:
    """Find the address that a From header really comes from. Group 1 is the address."""
    quoted = find_quoted(header)
    hidden = cover(header, quoted)
    open_shown = cover(header, [place for place in quoted if place[1]])  # shows what follows a quote that never ends
    for text in (hidden, open_shown):
        in_brackets = [match for match in re.finditer(r"<([^<>]*)>", text) if "@" in match.group(1)]
        for match, following in zip(in_brackets, in_brackets[1:] + [None]):
            if following is None or "," in text[match.end():following.start()]:  # a comma starts another sender
                return match
    found = find_addresses(hidden) or find_addresses(header)
    return found[-1] if found else None


def read_sender(header: str) -> tuple[str, str]:
    """Split a From header into the name that the reader sees and the real address.

    Python's own parser is not used, because for ceo@corp.com <a@evil.net> it returns the wrong address.
    """
    name, address = header, ""
    real = find_real_address(header)
    if real:
        name = header[:real.start()] + " " + header[real.end():]
        address = "".join(header[real.start(1):real.end(1)].split())
    name = clean_spaces(name.replace('"', "").replace("\\", ""))
    return decode_words(name), decode_words(address)


def read_reply_to(header: str) -> str:
    """Return all addresses of a Reply-To header, separated by commas."""
    found = find_addresses(cover(header, [place for place in find_quoted(header) if place[1]])) or find_addresses(header)
    return ", ".join(header[match.start():match.end()] for match in found)


def body_only_email(raw: bytes) -> Email:
    """Treat a file without a sender as the text of a message."""
    text = raw.decode("utf-8", errors="replace")
    return Email(False, "", "", "", "", text, links_in_text(text), [], "")


def parse_email(raw: bytes) -> Email:
    """Turn the bytes of an email file into an Email."""
    raw = raw.removeprefix(codecs.BOM_UTF8)
    if not raw.strip():
        raise InvalidEmail("The file is empty.")
    if b"\x00" in raw:
        raise InvalidEmail("The file is binary, not an email.")
    try:
        message = email.message_from_bytes(raw, policy=PlainHeaders(message_factory=SafeMessage))
        if "From" not in message:
            return body_only_email(raw)
        text, links, attachments = read_parts(message)
    except RecursionError:
        raise InvalidEmail("The email has too many messages nested inside each other.")
    sender_name, sender_address = read_sender(message.get("From", ""))
    return Email(
        has_headers=True,
        sender_name=sender_name,
        sender_address=sender_address,
        reply_to=read_reply_to(message.get("Reply-To", "")),
        subject=decode_words(message.get("Subject", "")),
        text=text,
        links=links,
        attachments=attachments,
        auth_results=message.get("Authentication-Results", ""),
    )


def registered_domain(host: str) -> str:
    """Return the domain that someone registered, for example "a.b.co.il" -> "b.co.il"."""
    host = host.lower()
    return extract_domain(host).top_domain_under_public_suffix or host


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
        add("link_mixed_letters", f"A link goes to {shown}, which mixes letters from different alphabets.")
    if is_ip_address(link.host):
        add("link_ip", f"A link goes to the number address {shown} instead of a named site.")
    elif link.host.rsplit(".", 1)[-1] in UNUSUAL_TLDS:
        add("link_unusual_tld", f"A link goes to {shown}, which has an unusual ending.")
    if "@" in parts.netloc:
        add("link_at_sign", f'A link uses "@" to hide that it really goes to {shown}.')
    if domain in SHORTENERS:
        add("link_shortener", f"A link uses the shortener {shown}, which hides where it leads.")
    if parts.scheme == "http" and not signals:  # not worth adding to a stronger sign
        add("link_http", f"A link to {shown} is not encrypted.")
    return signals


def check_links(email: Email) -> list[Signal]:
    """Check all links, reporting each deception once however many links repeat it."""
    found = {}
    for link in email.links:
        for signal in link_signals(link):
            found.setdefault((signal.id, signal.key), signal)
    return list(found.values())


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
                              f"The sender's domain {shown} looks like {org} but does not belong to it.", f"org:{org}")
    return list(signals.values())


def name_words(name: str) -> list[str]:
    """Return the words of a display name that can identify the sender."""
    plain = unicodedata.normalize("NFKD", clean_name(name)).encode("ascii", "ignore").decode().lower()
    words = [word for word in re.findall(r"[a-z]{4,}", plain) if word not in GENERIC_WORDS]
    return words[:MAX_NAME_WORDS]


def other_address_signals(name: str, domain: str) -> list[Signal]:
    """Find an address in the sender's name that is not at the sender's own domain."""
    for match in EMAIL_ADDRESS.finditer(clean_name(name)):
        other = registered_domain(match.group(1))
        if other != domain:
            org = None if other in FREE_MAIL else ORG_DOMAINS.get(other)
            return [Signal("sender_name_has_other_address", "sender",
                           f"The sender's name shows an address at {readable(other)}, "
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
                              f"The sender's domain {readable(domain)} mixes letters from different alphabets."))
    if DMARC_FAIL.search(email.auth_results):
        signals.append(Signal("sender_dmarc_fail", "sender",
                              f"The receiving mail server could not confirm that the email came from "
                              f"{readable(domain) or 'its sender'} (DMARC failed)."))
    for address in email.reply_to.split(", "):
        reply_domain = address_domain(address)
        if reply_domain and reply_domain != domain:
            signals.append(Signal("sender_reply_to_differs", "sender",
                                  f"Replies go to {readable(reply_domain)}, not to {readable(domain) or 'the sender'}."))
            break
    return signals


@functools.lru_cache(maxsize=1000)  # an error is not remembered, so a failed lookup is tried again
def registration_date(domain: str) -> datetime:
    """Ask the public registry (RDAP) when a domain was registered. Raises an error if unknown."""
    with urlopen(f"https://rdap.org/domain/{domain}", timeout=3) as answer:
        events = json.loads(answer.read(1_000_000))["events"]
    text = next(event["eventDate"] for event in events if event["eventAction"] == "registration")
    date = datetime.fromisoformat(text)
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def domain_age_days(domain: str) -> int | None:
    """Return how many days ago a domain was registered, or None if that is unknown."""
    try:
        domain = domain.encode("idna").decode()
        if not DOMAIN_NAME.fullmatch(domain) or is_ip_address(domain):  # nothing but a plain domain may leave the computer
            return None
        return (datetime.now(timezone.utc) - registration_date(domain)).days
    except (OSError, HTTPException, ValueError, LookupError, TypeError, StopIteration, RecursionError):
        return None


def make_phrase_index() -> dict[str, list[tuple]]:
    """Arrange all phrases by their first word, as (words, kind, group), so that lookup is quick."""
    phrases = [("pressure", "", PRESSURE)]
    phrases += [("harmless", kind, text) for kind, text in HARMLESS_AFTER.items()]
    for number, (_, actions, objects) in enumerate(REQUESTS):
        phrases += [("action", number, actions), ("object", number, objects)]
    index = {}
    for kind, group, text in phrases:
        for phrase in text.split(", "):
            words = [skeleton(word) for word in phrase.split()]
            index.setdefault(words[0], []).append((words, kind, group))
    return index


PHRASES = make_phrase_index()


def split_words(text: str) -> list[str]:
    """Split a text into words the way a reader sees it, without links, invisible characters or Hebrew vowels."""
    text = URL_PATTERN.sub(" ", remove_invisible(text).translate(LONG_LIGATURES))
    text = SHORT_HOURS.sub(r"\1 hours", unicodedata.normalize("NFKC", text).replace("\u2019", "'"))
    return re.findall(r"[^\W_]+(?:'[^\W_]+)*", HEBREW_VOWELS.sub("", text))


def word_forms(word: str) -> list[str]:
    """Return the forms of a word to look up: a number as "#", no plural "s", and no Hebrew prefixes."""
    if word.isdigit():
        return ["#"]
    forms = [skeleton(word)]
    if len(word) > 3 and forms[0].endswith("s"):
        forms.append(forms[0][:-1])
    for _ in range(2):  # Hebrew can have two prefixes, as in "ולחשבון"
        if len(forms[-1]) > 3 and forms[-1][0] in HEBREW_PREFIXES and forms[-1] not in WHOLE_WORDS:
            forms.append(forms[-1][1:])
    return forms


def phrases_at(forms: list[list[str]], start: int) -> list[tuple]:
    """Return the phrases that begin at this word, as (kind, group, end)."""
    found = []
    for form in forms[start]:
        for words, kind, group in PHRASES.get(form, []):
            end = start + len(words)
            if end <= len(forms) and all(word in forms[start + i] for i, word in enumerate(words[1:], 1)):
                found.append((kind, group, end))
    return found


def read_wording(words: list[str]) -> tuple[dict[str, str], str]:
    """Return the requests, as tag -> quote, and a quote of the first pressure phrase, if any."""
    forms = [word_forms(word) for word in words]
    requests, pressure, last = {}, "", {}  # last: where each kind of phrase was last seen, and its quote
    for start in range(len(words)):
        for kind, group, end in phrases_at(forms, start):
            quote = f'"{" ".join(words[start:end])}"'
            harmless_end, _ = last.get(("harmless", kind), (None, ""))
            if harmless_end is not None and start - harmless_end <= MAX_WORDS_TO_HARMLESS:
                continue
            last[kind, group] = (end, quote)
            if kind == "pressure":
                pressure = pressure or quote
            if kind not in ("action", "object"):
                continue
            partner_end, partner = last.get(("object" if kind == "action" else "action", group), (None, ""))
            if partner and 0 <= start - partner_end <= MAX_WORDS_BETWEEN:
                requests.setdefault(REQUESTS[group][0], f"{partner} and {quote}")
    return requests, pressure


def check_wording(email: Email) -> list[Signal]:
    """Check what the email asks the reader to do, and whether it applies pressure."""
    requests, pressure = read_wording(split_words(f"{email.subject}\n{email.text}"))
    asks = " and ".join(f"{REQUEST_MEANINGS[tag]} ({quote})" for tag, quote in requests.items())
    if requests and pressure:
        signal = Signal("wording_request_with_pressure", "wording",
                        f"The text asks the reader to {asks}, and applies pressure ({pressure}).")
    elif requests:
        signal = Signal("wording_request", "wording", f"The text asks the reader to {asks}.")
    elif pressure:
        signal = Signal("wording_pressure", "wording", f"The text applies pressure ({pressure}).")
    else:
        return []
    signal.tags = set(requests)
    return [signal]
