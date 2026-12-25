"""Turn an email file into an Email: its sender, text, links and attachments."""
import codecs
import email
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from html.parser import HTMLParser
from itertools import accumulate
from urllib.parse import SplitResult, unquote, urlsplit

from detector.headers import (InvalidEmail, PlainHeaders, SafeMessage, clean_spaces, decode_bytes, decode_words,
                              read_addresses, read_sender, remove_invisible)
from detector.names import is_ip_address

MAX_FILE_SIZE = 10 * 1024 * 1024
URL_PATTERN = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
# The start of a URL: "https://", then the user and host part, then everything else.
URL_PARTS = re.compile(r"((?:[a-z][a-z0-9+.-]*:)?//)([^/?#]*)(.*)", re.IGNORECASE | re.DOTALL)
# No working host name is this long, and Python gets very slow on a long one.
MAX_HOST_LENGTH = 1000
CONTROL_CHARACTERS = "".join(map(chr, range(33)))  # browsers ignore these around a URL
# Styles that make text invisible: "font-size: 0px" does, "font-size: 0.9em" does not.
HIDING_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|(?:font-size|opacity|max-height)\s*:\s*0(?![.0]*[1-9])",
                          re.IGNORECASE)
MIN_SPLIT_WORDS = 3  # fewer than this can be an accident
HIDDEN_LEVELS = 3  # how many levels of hidden text inside hidden text are tried, besides the deepest one
# Tags that cannot contain text, so hiding them hides nothing.
EMPTY_TAGS = {"area", "base", "basefont", "bgsound", "br", "col", "embed", "hr", "image", "img", "input", "keygen",
              "link", "meta", "param", "source", "track", "wbr"}
TABLE_PARTS = {"caption", "colgroup", "tbody", "td", "tfoot", "th", "thead", "tr"}  # ignored outside a table
BLOCK_TAGS = {"br", "p", "div", "li", "tr", "td", "h1", "h2", "h3", "h4", "h5", "h6"}


@dataclass(frozen=True)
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
    other_names: list[str]  # different names that the email gives to the same file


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
    mailing_list: str = ""  # the addresses that the email was sent to, if it came through a mailing list
    has_split_words: bool = False  # hidden text is planted in the middle of words


class HtmlReader(HTMLParser):
    """Collect the text and the links of an HTML page, and notice which text is hidden."""

    def __init__(self):
        """Start with nothing collected."""
        super().__init__()
        self.pieces = []  # all the text, in order
        self.text_outside_links = []
        self.anchors = []  # [href, first piece, piece after the last] for every <a> tag
        self.inside_link = False
        self.inside_code = False
        self.open_tags = []  # (tag, hides its text, first piece) for every open tag
        self.open_counts = Counter()  # how many of each tag are open
        self.level_changes = Counter()  # piece number -> how many more hidden parts cover the text from here on

    def handle_starttag(self, tag, attrs):
        """Remember links, hidden parts, hidden code and line breaks."""
        if tag in TABLE_PARTS and not self.open_counts["table"]:  # a browser ignores it
            return
        attrs = dict(attrs)
        if tag not in EMPTY_TAGS:
            self.open_tag(tag, attrs)
        if tag in ("script", "style"):
            self.inside_code = True
        elif tag == "a":
            self.end_link()
            self.anchors.append([attrs.get("href") or "", len(self.pieces), None])
            self.inside_link = True
            self.text_outside_links.append(" ")  # keep the text around the link apart
        elif tag in BLOCK_TAGS:
            self.handle_data(" ")

    def handle_startendtag(self, tag, attrs):
        """Read "<span/>" like a browser does: as a tag that stays open."""
        self.handle_starttag(tag, attrs)
        if tag in ("a", "script", "style"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        """Notice where links, hidden parts and hidden code end."""
        if tag in ("script", "style"):
            self.inside_code = False
        elif tag == "a":
            self.end_link()
        elif tag in BLOCK_TAGS:
            self.handle_data(" ")
        self.close_tag(tag)

    def handle_data(self, data):
        """Keep text that is not code."""
        if self.inside_code:
            return
        self.pieces.append(data)
        if not self.inside_link:
            self.text_outside_links.append(data)

    def end_link(self):
        """Remember where the text of the current link ends."""
        if self.inside_link:
            self.anchors[-1][2] = len(self.pieces)
            self.inside_link = False

    def open_tag(self, tag, attrs):
        """Remember a tag that can contain text, and whether it hides it."""
        hides = "hidden" in attrs or bool(HIDING_STYLE.search(attrs.get("style") or ""))
        self.open_tags.append((tag, hides, len(self.pieces)))
        self.open_counts[tag] += 1

    def close_tag(self, tag):
        """Close a tag and every tag inside it. Only a part that was closed counts as hidden."""
        while self.open_counts[tag]:
            last, hides, start = self.open_tags.pop()
            self.open_counts[last] -= 1
            if hides:
                self.level_changes[start] += 1
                self.level_changes[len(self.pieces)] -= 1
            if last == tag:
                break

    def hidden_levels(self):
        """Return for every piece of text how many hidden parts it is inside."""
        return list(accumulate(self.level_changes[number] for number in range(len(self.pieces))))


def without_hidden(pieces: list[str], levels: list[int], hidden_from: int) -> tuple[str, int]:
    """Join the text without the pieces from this hidden level on, and count the words that they split."""
    shown, last, after_hidden, split_words = [], "", False, 0
    for piece, level in zip(pieces, levels):
        piece = remove_invisible(piece)
        if level >= hidden_from:
            after_hidden = after_hidden or bool(piece.strip())
        elif piece:
            split_words += after_hidden and bool(last.strip()) and not piece[0].isspace()
            shown.append(piece)
            last, after_hidden = piece[-1], False
    return clean_spaces("".join(shown)), split_words


def read_shown_text(pieces: list[str], levels: list[int]) -> tuple[str, int]:
    """Return the text without the hidden parts that split its words, and how many words they split.

    A sender can make the whole email look hidden to us but not to a browser. So hidden parts are removed at several
    levels, one at a time, and the level that joins the most words is the one that is used.
    """
    best_text, most_split = "", 0
    deepest = max(levels, default=0)
    for level in sorted({*range(1, min(deepest, HIDDEN_LEVELS) + 1), deepest} - {0}):
        text, split_words = without_hidden(pieces, levels, level)
        if split_words > most_split:
            best_text, most_split = text, split_words
    return best_text, most_split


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


def read_html(html: str) -> tuple[str, list[Link], bool]:
    """Return the text and the links of an HTML page, and whether hidden text splits its words."""
    reader = HtmlReader()
    # "<![" can crash HTMLParser. With a space it is read as a comment, like a browser does.
    reader.feed(html.replace("<![", "<! ["))
    reader.close()
    reader.end_link()
    levels = reader.hidden_levels()
    links = []
    for href, start, end in reader.anchors:
        links.append(make_link(href.strip(), clean_spaces("".join(reader.pieces[start:end]))))
        shown_text, split_words = read_shown_text(reader.pieces[start:end], levels[start:end])
        if split_words:
            links.append(make_link(href.strip(), shown_text))
    links = [link for link in links if link]
    links += links_in_text("".join(reader.text_outside_links))
    text = clean_spaces("".join(reader.pieces))
    shown_text, split_words = read_shown_text(reader.pieces, levels)
    if split_words:  # the full text stays too, so that marking text as hidden cannot keep it from the checks
        text += "\n" + shown_text
    return text, links, split_words >= MIN_SPLIT_WORDS


def decode_part(part) -> str:
    """Decode the text of one email part."""
    return decode_bytes(part.get_payload(decode=True) or b"", part.get_content_charset() or "utf-8")


def is_file(part) -> bool:
    """Tell whether the sender marked a part as an attached file."""
    return part.get_content_disposition() == "attachment" or bool(part.file_names())


def is_body(part) -> bool:
    """Tell whether a part has text that should be read as part of the message."""
    if part.get_content_maintype() == "multipart":  # broken: its parts could not be split
        return True
    is_text = part.get_content_type() in ("text/plain", "text/html")
    return is_text and part.get_content_disposition() != "attachment"


def make_attachment(part) -> Attachment:
    """Collect the names, the type and the content of an attached file."""
    first, *others = part.file_names() or [""]
    return Attachment(first, part.get_content_type(), part.get_payload(decode=True) or b"", others)


def read_parts(message) -> tuple[str, list[Link], list[Attachment], bool]:
    """Collect text, links and attachments from all parts, and whether hidden text splits words."""
    texts, links, attachments, has_split_words = [], [], [], False
    for part in message.walk():
        if part.is_multipart():  # a container: walk() visits what is inside it
            if is_file(part):  # such as a forwarded email, which has a name of its own
                attachments.append(make_attachment(part))
            continue
        # A part with a filename can be both a file and body text, so that neither hides the other.
        if is_file(part) or not is_body(part):
            attachments.append(make_attachment(part))
        if not is_body(part):
            continue
        content = decode_part(part)
        if part.get_content_type() == "text/html":
            text, found, is_split = read_html(content)
            has_split_words = has_split_words or is_split
        else:
            text, found = content, links_in_text(content)
        texts.append(text)
        links += found
    return "\n".join(texts), links, attachments, has_split_words


def read_mailing_list(message) -> str:
    """Return the addresses that an email was sent to, or "" if it is not marked as sent through a mailing list."""
    if not any(header in message for header in ("List-Id", "List-Post", "Mailing-List")):
        return ""
    return ", ".join(read_addresses(message.get(header, "")) for header in ("To", "Cc"))


def body_only_email(raw: bytes) -> Email:
    """Treat a file without a sender as the text of a message."""
    text = raw.decode("utf-8", errors="replace")
    return Email(False, "", "", "", "", text, links_in_text(text), [], "")


def parse_email(raw: bytes) -> Email:
    """Turn the bytes of an email file into an Email."""
    if len(raw) > MAX_FILE_SIZE:
        raise InvalidEmail("The file is larger than 10MB.")
    raw = raw.removeprefix(codecs.BOM_UTF8)
    if not raw.strip():
        raise InvalidEmail("The file is empty.")
    if b"\x00" in raw:
        raise InvalidEmail("The file is binary, not an email.")
    try:
        message = email.message_from_bytes(raw, policy=PlainHeaders(message_factory=SafeMessage))
        if "From" not in message:
            return body_only_email(raw)
        text, links, attachments, has_split_words = read_parts(message)
    except RecursionError:
        raise InvalidEmail("The email has too many messages nested inside each other.")
    sender_name, sender_address = read_sender(message.get("From", ""))
    return Email(
        has_headers=True,
        sender_name=sender_name,
        sender_address=sender_address,
        reply_to=read_addresses(message.get("Reply-To", "")),
        subject=decode_words(message.get("Subject", "")),
        text=text,
        links=links,
        attachments=attachments,
        auth_results=message.get("Authentication-Results", ""),
        mailing_list=read_mailing_list(message),
        has_split_words=has_split_words,
    )
