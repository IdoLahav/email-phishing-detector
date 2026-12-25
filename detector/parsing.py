"""Turn an email file into an Email: its sender, text, links and attachments."""
import codecs
import email
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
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
HIDING_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|(?:font-size|opacity)\s*:\s*0(?![.0]*[1-9])",
                          re.IGNORECASE)
TAGS_WITHOUT_END = {"br", "hr", "img", "input", "link", "meta"}
MIN_SPLIT_WORDS = 3  # fewer than this can be an accident
BLOCK_TAGS = {"br", "p", "div", "li", "tr", "td", "h1", "h2", "h3", "h4", "h5", "h6"}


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
    recipients: str = ""
    has_split_words: bool = False  # hidden text is planted in the middle of words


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
        self.shown_pieces = [""]  # the text without the hidden parts
        self.hidden_tag, self.hidden_depth = "", 0  # the tag that hides the text now, and how many are open
        self.hidden_letters = False  # hidden text was found since the last shown text
        self.split_words = 0

    def notice_hiding(self, tag, attrs):
        """Remember when hidden text starts."""
        if self.hidden_depth:
            self.hidden_depth += tag == self.hidden_tag
        elif tag not in TAGS_WITHOUT_END and HIDING_STYLE.search(dict(attrs).get("style") or ""):
            self.hidden_tag, self.hidden_depth = tag, 1

    def handle_starttag(self, tag, attrs):
        """Remember links, hidden code and line breaks."""
        self.notice_hiding(tag, attrs)
        if tag in ("script", "style"):
            self.inside_code = True
        elif tag == "a":
            self.anchors.append([dict(attrs).get("href") or "", []])
            self.inside_link = True
            self.text_outside_links.append(" ")  # keep the text around the link apart
        elif tag in BLOCK_TAGS:
            self.handle_data(" ")

    def handle_endtag(self, tag):
        """Notice where links, hidden code and hidden text end."""
        if self.hidden_depth and tag == self.hidden_tag:
            self.hidden_depth -= 1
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
        self.notice_split_word(data)
        if self.inside_link:
            self.anchors[-1][1].append(data)
        else:
            self.text_outside_links.append(data)


    def notice_split_word(self, data):
        """Collect the shown text, and count words with hidden text in their middle."""
        if self.hidden_depth:
            self.hidden_letters = self.hidden_letters or not data.isspace()
        elif data:
            if self.hidden_letters and self.shown_pieces[-1][-1:].isalnum() and data[0].isalnum():
                self.split_words += 1
            self.shown_pieces.append(data)
            self.hidden_letters = False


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
    links = [make_link(href.strip(), clean_spaces("".join(pieces))) for href, pieces in reader.anchors]
    links = [link for link in links if link]
    links += links_in_text("".join(reader.text_outside_links))
    text = clean_spaces("".join(reader.text_pieces))
    has_split_words = reader.split_words >= MIN_SPLIT_WORDS
    if has_split_words:  # the full text stays too, so that marking text as hidden cannot keep it from the checks
        text += "\n" + clean_spaces("".join(reader.shown_pieces))
    return text, links, has_split_words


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
        recipients=", ".join(read_addresses(message.get(header, "")) for header in ("To", "Cc")),
        has_split_words=has_split_words,
    )
