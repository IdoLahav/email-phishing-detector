"""Check 4: risky attachments. Files are never run or unpacked: only names and marks in the content are read."""
import io
import re
import struct
import unicodedata
import zipfile

from detector.headers import clean_spaces, remove_invisible
from detector.parsing import Attachment, Email
from detector.scoring import POINTS, Signal

RUNS_CODE = {"exe", "scr", "bat", "cmd", "pif", "msi", "msix", "msp", "appx", "appinstaller", "dll", "cpl",
             "js", "jse", "vbs", "vbe", "wsf", "wsh", "sct", "hta", "ps1", "psm1", "lnk", "url", "reg", "inf", "chm",
             "jar", "xll", "iso", "img", "vhd", "vhdx", "apk", "app", "dmg", "pkg", "deb", "rpm", "sh", "py", "pyw",
             "library-ms", "search-ms", "settingcontent-ms"}
# Endings that people trust, which can hide the real ending after them.
LOOKS_HARMLESS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif",
                  "mp3", "mp4", "zip", "html", "htm"}
MACRO_FILES = {"docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppsm", "ppam", "sldm"}
WEB_PAGES = {"html", "htm", "shtml", "xhtml", "mht", "mhtml"}
REVERSING_MARKS = {"\u202e", "\u202d"}  # they make "fdp.exe" look like "exe.pdf"
PROGRAM_STARTS = (b"MZ", b"\x7fELF")  # the first bytes of a Windows or Linux program
ACTIVE_PICTURE = re.compile(rb"<script|[\s\"'/]on[a-z]+\s*=|javascript:", re.IGNORECASE)  # code in an SVG picture
MAX_NAME_LENGTH = 300  # only the end of a longer name is checked
MAX_SHOWN_LENGTH = 100
OLD_OFFICE_START = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OLD_OFFICE_MACROS = "_VBA_PROJECT".encode("utf-16-le")
ZIP_ERRORS = (zipfile.BadZipFile, struct.error, OSError, ValueError, LookupError, OverflowError, NotImplementedError)


def visible(name: str) -> str:
    """Return a file name as the reader sees it, without control characters and long runs of spaces."""
    return clean_spaces("".join(letter for letter in remove_invisible(name)
                                if letter.isspace() or unicodedata.category(letter) != "Cc"))


def endings(filename: str) -> list[str]:
    """Return the endings of a file name in lower case: "Invoice.PDF.exe" gives ["pdf", "exe"]."""
    name = visible(filename).rstrip(". ")[-MAX_NAME_LENGTH:]  # Windows ignores dots and spaces at the end
    name = unicodedata.normalize("NFKC", name).lower().rstrip(". ")
    return [part.strip() for part in name.split(".")[1:]]


def name_sign(filename: str) -> str | None:
    """Return the id of the strongest sign in the name of a file, or None."""
    if REVERSING_MARKS & set(filename):
        return "file_reversed_name"
    *before, last = endings(filename) or [""]
    # ".com" is also an old program ending, but alone it is usually a site name, such as "Your order at amazon.com".
    if last in RUNS_CODE | {"com"} and before and before[-1] in LOOKS_HARMLESS:
        return "file_double_extension"
    if last in RUNS_CODE:
        return "file_runs_code"
    if last in MACRO_FILES:
        return "file_macros"
    return "file_html" if last in WEB_PAGES else None


def has_macros(data: bytes) -> bool:
    """Tell whether an Office document contains macros, whatever its name is."""
    is_new_office = data.startswith(b"PK") and b"vbaProject.bin" in data
    return is_new_office or (data.startswith(OLD_OFFICE_START) and OLD_OFFICE_MACROS in data)


def is_program(data: bytes) -> bool:
    """Tell whether a file is a program. A text can also start with "MZ", but it has no zero bytes."""
    return data.startswith(PROGRAM_STARTS) and b"\x00" in data[:1000]


def content_sign(attachment: Attachment) -> str | None:
    """Return the id of a sign in the content of a file, or None."""
    data = attachment.data
    last_endings = {(endings(name) or [""])[-1] for name in [attachment.filename, *attachment.other_names]}
    if is_program(data) and not last_endings & RUNS_CODE:
        return "file_disguised_program"
    if has_macros(data):
        return "file_macros"
    is_page = last_endings == {""} and attachment.content_type == "text/html"
    is_picture = "svg" in last_endings or attachment.content_type == "image/svg+xml"
    is_active = is_picture and ACTIVE_PICTURE.search(data.replace(b"\x00", b""))  # UTF-16 text has zero bytes
    return "file_html" if is_page or is_active else None


def read_zip(data: bytes) -> tuple[list[str], bool]:
    """Return the names of the files in a ZIP, and whether any of them needs a password. Nothing is unpacked."""
    if b"PK\x05\x06" not in data:  # the mark at the end of every ZIP
        return [], False
    try:
        files = zipfile.ZipFile(io.BytesIO(data)).infolist()
    except ZIP_ERRORS:  # damaged, or not a ZIP
        return [], False
    return [file.filename for file in files], any(file.flag_bits & 1 for file in files)


def short(name: str) -> str:
    """Prepare a file name for a reason: visible letters only, and not too long."""
    name = visible(name) or "without a name"
    half = MAX_SHOWN_LENGTH // 2
    return name if len(name) <= MAX_SHOWN_LENGTH else f"{name[:half]}...{name[-half:]}"


def explain(sign: str, name: str) -> str:
    """Describe a sign in a file for the reader."""
    return {
        "file_double_extension": f"The file {name} is a program that looks like a document because of its double ending.",
        "file_reversed_name": f"The file {name} has a hidden character that reverses part of its name.",
        "file_disguised_program": f"The file {name} is really a program.",
        "file_runs_code": f"The file {name} can run code on the computer.",
        "file_macros": f"The Office document {name} can contain macros, which are small programs.",
        "file_html": f"The file {name} is a web page or a picture with code, which can show a fake login form.",
        "file_locked_zip": f"The ZIP file {name} has a password, so antivirus programs cannot look inside.",
    }[sign]


def attachment_signal(attachment: Attachment) -> Signal | None:
    """Return the strongest sign in one attached file, or None."""
    names = [attachment.filename, *attachment.other_names]
    inside, is_locked = read_zip(attachment.data)
    # Every sign that was found, as (sign, name of the file, whether it is inside the ZIP).
    found = [(name_sign(name), name, False) for name in names]
    found.append((content_sign(attachment), names[0], False))
    if is_locked:
        found.append(("file_locked_zip", names[0], False))
    found += [(sign, name, True) for name in inside
              if (sign := name_sign(name)) and POINTS[sign] >= POINTS["file_runs_code"]]  # only programs
    found = [item for item in found if item[0]]
    if not found:
        return None
    sign, name, is_inside = max(found, key=lambda item: POINTS[item[0]])
    shown = f"{short(name)} inside {short(names[0])}" if is_inside else short(name)
    return Signal(sign, "attachments", explain(sign, shown))


def check_attachments(email: Email) -> list[Signal]:
    """Check every attached file and return the strongest sign of each one."""
    signals = [attachment_signal(attachment) for attachment in email.attachments]
    return [signal for signal in signals if signal]
