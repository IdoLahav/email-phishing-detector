"""Read an email file and pull out the parts that the phishing checks need."""
import codecs
import email
import email.policy
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

import tldextract

URL_PATTERN = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
BLOCK_TAGS = {"br", "p", "div", "li", "tr", "td", "h1", "h2", "h3", "h4", "h5", "h6"}
# An empty list of suffix URLs makes tldextract use its built-in list, without the network.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())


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


class SafePolicy(email.policy.EmailPolicy):
    """The default email rules, but a broken header never stops the program."""

    def header_fetch_parse(self, name, value):
        """Return the parsed header, or its plain text if Python fails to parse it."""
        try:
            return super().header_fetch_parse(name, value)
        except Exception:  # Python's header parser can crash on malformed input
            return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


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


def make_link(url: str, text: str = "") -> Link | None:
    """Build a Link, or return None if the URL does not point to a web host."""
    try:
        parts = urlsplit(url.replace("\\", "/"))  # browsers read "\\" as "/"
    except ValueError:
        return None
    if parts.scheme not in ("http", "https", "") or not parts.hostname:
        return None
    return Link(url, parts.hostname.rstrip("."), text)


def trim_url(url: str) -> str:
    """Remove punctuation after a URL, but keep the "]" that closes an IPv6 address."""
    extra_brackets = url.count("]") - url.count("[")  # counted once, so long input stays fast
    end = len(url)
    while end and url[end - 1] in ".,;:!?)]}":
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


def decode_part(part) -> str:
    """Decode the text of one email part, falling back to UTF-8."""
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", errors="replace")
    except (LookupError, ValueError):  # the email names a charset that cannot be used
        return data.decode("utf-8", errors="replace")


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
            attachments.append(Attachment(part.get_filename() or "", part.get_content_type(), data))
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


def read_address(message, name: str) -> tuple[str, str]:
    """Return the display name and address from a header such as From."""
    try:
        first = message[name].addresses[0]
        # Without a domain, addr_spec can be "<>", so take only the part before the "@".
        return first.display_name, first.addr_spec if first.domain else first.username
    except (AttributeError, IndexError):  # the header is missing, empty or broken
        return "", ""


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
        message = email.message_from_bytes(raw, policy=SafePolicy())
        if "From" not in message:
            return body_only_email(raw)
        text, links, attachments = read_parts(message)
    except RecursionError:
        raise InvalidEmail("The email has too many messages nested inside each other.")
    sender_name, sender_address = read_address(message, "From")
    return Email(
        has_headers=True,
        sender_name=sender_name,
        sender_address=sender_address,
        reply_to=read_address(message, "Reply-To")[1],
        subject=str(message.get("Subject", "")),
        text=text,
        links=links,
        attachments=attachments,
        auth_results=str(message.get("Authentication-Results", "")),
    )


def registered_domain(host: str) -> str:
    """Return the domain that someone registered, for example "a.b.co.il" -> "b.co.il"."""
    host = host.lower()
    return extract_domain(host).top_domain_under_public_suffix or host
