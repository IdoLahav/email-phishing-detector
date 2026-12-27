"""Read email headers with our own code, because hostile headers can crash or mislead Python's reader."""
import binascii
import email.message
import email.policy
import functools
import quopri
import re
import unicodedata
from urllib.parse import unquote_to_bytes

MAX_HEADER_LENGTH = 100_000  # an email with a longer header is refused
MAX_SHOWN_LENGTH = 200
MAX_BODY_LENGTH = 20_000
# Characters that browsers skip in a host name although they are not format characters.
SKIPPED_MARKS = {"\u034f", "\u180b", "\u180c", "\u180d", "\u180f",
                 *map(chr, range(0xfe00, 0xfe10)), *map(chr, range(0xe0100, 0xe01f0))}
# For example =?utf-8?b?UGF5UGFs?= : the charset, "b" or "q" for the kind of code, and the coded text.
ENCODED_WORD = re.compile(r"=\?([^?\s*]{1,40})(?:\*[^?\s]{0,40})?\?([bq])\?([^?]*)\?=", re.IGNORECASE)
# One detail of a header: its name, and its value with or without quotes. It starts at a ";" or at the first
# space of a run (starting at every space would be slow).
PARAMETER = re.compile(r'(?:;|(?<!\s)(?=\s))\s*+([^\s=;"]++)\s*+=\s*+("(?:[^"\\]|\\.)*+"|[^;]*)')


class InvalidEmail(ValueError):
    """The file is empty or is not an email."""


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


def is_charset(name: str) -> bool:
    """Tell whether Python can decode text with this charset. Some names exist but always fail."""
    try:
        b"\xff".decode(name, errors="replace")
        return True
    except (LookupError, ValueError):
        return False


class SafeMessage(email.message.EmailMessage):
    """An email message that finds details such as the boundary and the filename with our own code."""

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        """Return one detail of a header. Python calls this to find the boundary, the charset and the filename."""
        for name, value in self.raw_items():
            if name.lower() == header.lower():
                found = read_parameters(header_text(value)).get(param, [failobj])[0]
                return failobj if param == "charset" and found is not failobj and not is_charset(found) else found
        return failobj

    def file_names(self) -> list[str]:
        """Return every different name that the email gives to this part as a file."""
        names = []
        for header, value in self.raw_items():
            if header.lower() in ("content-disposition", "content-type"):
                details = read_parameters(header_text(value))
                names += details.get("filename", []) + details.get("name", [])
        return list(dict.fromkeys(decode_words(name) for name in names if name))


def clean_spaces(text: str) -> str:
    """Turn every run of spaces and new lines into one space."""
    return " ".join(text.split())


def shorten(text: str, limit: int) -> str:
    """Shorten a long text by removing its middle. The end stays, because it can hold the real address or ending."""
    half = limit // 2
    return text if len(text) <= limit else f"{text[:half]}...{text[-half:]}"


def printable(text: str) -> str:
    """Remove characters that could control the terminal or change the order of the text."""
    return "".join(letter if letter.isprintable() else " " for letter in text)


def one_line(text: str) -> str:
    """Prepare a text from the email to be shown and saved: one line, printable and not too long."""
    return shorten(clean_spaces(printable(text)), MAX_SHOWN_LENGTH)


def readable_body(text: str) -> str:
    """Prepare the message of an email to be shown and saved: printable, without big gaps and not too long."""
    lines = [clean_spaces(printable(line)) for line in remove_invisible(text[:MAX_BODY_LENGTH]).splitlines()]
    body = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    return f"{body}\n\n[The rest is not shown.]" if len(text) > MAX_BODY_LENGTH else body


def remove_invisible(text: str) -> str:
    """Remove characters that are not shown, such as a soft hyphen or a zero-width space."""
    invisible = {ord(letter): None for letter in set(text)  # each different letter is looked up only once
                 if unicodedata.category(letter) == "Cf" or letter in SKIPPED_MARKS}
    return text.translate(invisible) if invisible else text


def decode_bytes(data: bytes, charset: str) -> str:
    """Turn bytes into text, falling back to UTF-8 when the charset cannot be used."""
    try:
        text = data.decode(charset, errors="replace")
    except (LookupError, ValueError):
        text = data.decode("utf-8", errors="replace")
    return text.encode("utf-8", "replace").decode()  # removes half letters, which cannot be saved or shown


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
def read_parameters(text: str) -> dict[str, list[str]]:
    """Read details such as: ; charset=utf-8; filename="a.pdf". A long one can be split into numbered pieces.

    A detail can be given more than once, and mail programs do not agree on which one to use, so all are kept.
    """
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
            values.setdefault(name, []).append(value)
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
        values.setdefault(name, []).insert(0, decode_bytes(data, charset or "utf-8"))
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


def read_addresses(header: str) -> str:
    """Return all addresses of a header such as Reply-To, separated by commas."""
    found = find_addresses(cover(header, [place for place in find_quoted(header) if place[1]])) or find_addresses(header)
    return ", ".join(header[match.start():match.end()] for match in found)
