"""Tests for detector.py."""
import base64
import email
import email.policy
import time
from email.message import EmailMessage

import pytest

from detector import InvalidEmail, parse_email, registered_domain


def make_email(sender, subject="Hello", body="", html=None, reply_to=None, auth=None, attachments=()):
    """Build the raw bytes of an email for a test."""
    message = EmailMessage()
    message["From"] = sender
    message["Subject"] = subject
    if reply_to:
        message["Reply-To"] = reply_to
    if auth:
        message["Authentication-Results"] = auth
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    for filename, data in attachments:
        message.add_attachment(data, maintype="application", subtype="octet-stream", filename=filename)
    return message.as_bytes()


def test_parses_sender_and_reply_to():
    e = parse_email(make_email("Bank <a@x.com>", reply_to="b@y.net"))
    assert (e.sender_name, e.sender_address, e.reply_to) == ("Bank", "a@x.com", "b@y.net")


def test_parses_subject_and_topmost_auth_results():
    raw = (b"Authentication-Results: mx.mine.com; spf=fail\r\n"
           b"Authentication-Results: mx.other.com; spf=pass\r\n"
           b"From: a@x.com\r\nSubject: Urgent\r\n\r\nhi")
    e = parse_email(raw)
    assert e.subject == "Urgent"
    assert e.auth_results == "mx.mine.com; spf=fail"


def test_reads_both_text_and_html():
    e = parse_email(make_email("a@x.com", body="plain part", html="<p>html part</p>"))
    assert "plain part" in e.text and "html part" in e.text


def test_skips_script_and_style_text():
    html = "<style>p {color: red}</style><script>steal()</script><p>pass<b>word</b></p><p>now</p>"
    e = parse_email(make_email("a@x.com", html=html))
    assert "password now" in e.text
    assert "color" not in e.text and "steal" not in e.text


def test_collects_links_from_html_and_text():
    e = parse_email(make_email("a@x.com", body="see https://One.com/x", html='<a href="https://two.com">mybank.com</a>'))
    assert {(l.host, l.text) for l in e.links} == {("one.com", ""), ("two.com", "mybank.com")}


def test_link_host_has_no_port_or_user_and_url_has_no_final_dot():
    e = parse_email(make_email("a@x.com", body="Go to http://bank.com@Evil.com:8080/login."))
    assert [(l.url, l.host) for l in e.links] == [("http://bank.com@Evil.com:8080/login", "evil.com")]


def test_finds_bare_url_in_html_and_ignores_non_web_links():
    html = '<p>open https://bare.com</p><a href="mailto:a@b.com">mail</a><a href="#top">top</a><a href="http://[bad">x</a>'
    e = parse_email(make_email("a@x.com", html=html))
    assert [l.host for l in e.links] == ["bare.com"]


def test_collects_attachments_and_keeps_them_out_of_the_text():
    e = parse_email(make_email("a@x.com", body="hi", attachments=[("invoice.pdf", b"%PDF secret")]))
    assert [(a.filename, a.content_type, a.data) for a in e.attachments] == [
        ("invoice.pdf", "application/octet-stream", b"%PDF secret")]
    assert "secret" not in e.text


def test_file_without_sender_is_treated_as_body():
    e = parse_email("Hi: please pay\nhttps://x.com".encode())
    assert not e.has_headers and "please pay" in e.text and e.links[0].host == "x.com"


def test_byte_order_mark_does_not_hide_the_sender():
    e = parse_email(b"\xef\xbb\xbfFrom: a@x.com\r\n\r\nhi")
    assert e.has_headers and e.sender_address == "a@x.com"


@pytest.mark.parametrize("raw", [b"", b"  \n", b"MZ\x00\x01\x00\x02"])
def test_rejects_empty_or_binary(raw):
    with pytest.raises(InvalidEmail):
        parse_email(raw)


def test_hebrew_windows_1255():
    raw = b"From: a@x.com\r\nContent-Type: text/plain; charset=windows-1255\r\n\r\n" + "הזן סיסמה".encode("windows-1255")
    assert "הזן סיסמה" in parse_email(raw).text


@pytest.mark.parametrize("content_type", [b"text/plain", b"text/plain; charset=no-such-charset"])
def test_missing_or_unknown_charset_is_read_as_utf8(content_type):
    raw = b"From: a@x.com\r\nContent-Type: " + content_type + b"\r\n\r\n" + "הזן סיסמה".encode("utf-8")
    assert "הזן סיסמה" in parse_email(raw).text


@pytest.mark.parametrize("sender", [b"", b"<", b'"', b"a@", b"@", b"=?utf-8?q?", b"a@[", b"<a@x.com", b";:"])
def test_broken_sender_header_does_not_crash(sender):
    e = parse_email(b"From: " + sender + b"\r\n\r\nhi")
    assert e.has_headers and "hi" in e.text


def test_forwarded_email_links_are_found():
    outer = email.message_from_bytes(make_email("a@x.com", body="fwd"), policy=email.policy.default)
    outer.add_attachment(email.message_from_bytes(make_email("b@y.com", body="http://192.0.2.10/a"), policy=email.policy.default))
    assert "192.0.2.10" in [l.host for l in parse_email(outer.as_bytes()).links]


@pytest.mark.parametrize("host, expected", [
    ("www.leumi.co.il", "leumi.co.il"),
    ("a.b.co.il", "b.co.il"),
    ("Mail.Google.COM", "google.com"),
    ("192.0.2.10", "192.0.2.10"),
    ("localhost", "localhost"),
])
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


@pytest.mark.parametrize("junk", ["<![x y]>", "<![ >", "<!--[if mso]>outlook<![endif]-->"])
def test_unusual_html_markup_does_not_crash_or_hide_links(junk):
    e = parse_email(make_email("a@x.com", html=junk + '<a href="https://evil.com">here</a>'))
    assert [l.host for l in e.links] == ["evil.com"]


@pytest.mark.parametrize("header", [
    "Content-Type: text/plain; name*",
    "Content-Type: message/rfc822; name*",
    "Content-Disposition: inline; charset*",
])
def test_header_that_crashes_python_parser_is_still_read(header):
    e = parse_email(f"From: a@x.com\r\n{header}\r\n\r\nhttps://evil.com".encode())
    assert e.sender_address == "a@x.com"


def test_broken_parameter_does_not_hide_the_attachment_name():
    raw = b'From: a@x.com\r\nContent-Disposition: attachment; filename="run.exe"; x*\r\n\r\nMZ'
    assert [a.filename for a in parse_email(raw).attachments] == ["run.exe"]


def test_rejects_email_nested_too_deeply():
    raw = b"From: a@x.com\r\n" + b"Content-Type: message/rfc822\r\n\r\n" * 2000 + b"hi"
    with pytest.raises(InvalidEmail):
        parse_email(raw)


def test_empty_angle_brackets_give_no_sender_address():
    assert parse_email(b"From: <>\r\n\r\nhi").sender_address == ""


@pytest.mark.parametrize("charset", ["idna", "undefined", "punycode"])
def test_unusable_charset_is_read_as_utf8(charset):
    raw = f"From: a@x.com\r\nContent-Type: text/plain; charset={charset}\r\n\r\n".encode()
    e = parse_email(raw + b"\xff https://evil.com")
    assert [l.host for l in e.links] == ["evil.com"]


@pytest.mark.parametrize("content_type", ["multipart/mixed", "multipart/mixed; boundary=wrong"])
def test_broken_multipart_is_read_as_body_text(content_type):
    raw = f"From: a@x.com\r\nContent-Type: {content_type}\r\n\r\n--real\r\n\r\nPay at https://evil.com\r\n--real--\r\n"
    e = parse_email(raw.encode())
    assert "Pay at" in e.text
    assert [l.host for l in e.links] == ["evil.com"]
    assert e.attachments == []


@pytest.mark.parametrize("body", ["http://[2001:db8::1]", "(see http://[2001:db8::1])."])
def test_bare_ipv6_link_keeps_its_bracket(body):
    e = parse_email(make_email("a@x.com", body=body))
    assert [(l.url, l.host) for l in e.links] == [("http://[2001:db8::1]", "2001:db8::1")]


def test_text_around_a_link_does_not_merge_into_a_url():
    e = parse_email(make_email("a@x.com", html='https://x.com<a href="https://y.com">y</a>and'))
    assert sorted(l.host for l in e.links) == ["x.com", "y.com"]


def test_backslash_in_url_is_read_as_slash():
    url = "http://evil.com\\@bank.com"
    e = parse_email(make_email("a@x.com", body=url))
    assert [(l.url, l.host) for l in e.links] == [(url, "evil.com")]


def test_broken_multipart_marked_as_attachment_is_listed_and_read():
    raw = (b'From: a@x.com\r\nContent-Type: multipart/mixed; name="invoice.exe"\r\n'
           b'Content-Disposition: attachment; filename="invoice.exe"\r\n'
           b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(b"MZ https://evil.com"))
    e = parse_email(raw)
    assert [(a.filename, a.data) for a in e.attachments] == [("invoice.exe", b"MZ https://evil.com")]
    assert [l.host for l in e.links] == ["evil.com"]


def test_long_run_of_brackets_after_a_url_is_parsed_quickly():
    raw = b"From: a@x.com\r\n\r\nhttp://a.com" + b"]" * 1_000_000
    start = time.perf_counter()
    e = parse_email(raw)
    assert time.perf_counter() - start < 5
    assert [l.url for l in e.links] == ["http://a.com"]


@pytest.mark.parametrize("headers", [
    'Content-Type: text/html; name="m.html"',
    'Content-Type: text/html\r\nContent-Disposition: inline; filename="m.html"',
])
def test_text_part_with_a_filename_is_listed_and_read(headers):
    raw = f'From: a@x.com\r\n{headers}\r\n\r\n<p>Pay now <a href="https://evil.com">here</a></p>'
    e = parse_email(raw.encode())
    assert "Pay now" in e.text
    assert [l.host for l in e.links] == ["evil.com"]
    assert [a.filename for a in e.attachments] == ["m.html"]


def test_text_part_marked_as_attachment_is_not_read():
    raw = (b'From: a@x.com\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename="m.html"\r\n\r\n'
           b'<p>Pay now <a href="https://evil.com">here</a></p>')
    e = parse_email(raw)
    assert (e.text, e.links) == ("", [])
    assert [a.filename for a in e.attachments] == ["m.html"]
