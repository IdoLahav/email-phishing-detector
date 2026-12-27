"""Tests for the detector."""
import base64
import datetime
import email
import email.policy
import io
import json
import os
import quopri
import re
import sqlite3
import threading
import time
import tracemalloc
import zipfile
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from pathlib import Path

import psycopg
import pytest
import redis
from botocore.exceptions import EndpointConnectionError
from sqlalchemy import create_engine, event

import app as web
import cloud
import detector
from detector import analyze, names, parsing, sender
from detector.__main__ import main
from detector.attachments import check_attachments
from detector.headers import InvalidEmail
from detector.links import check_links
from detector.names import find_impersonated_org, has_mixed_letters, registered_domain
from detector.parsing import parse_email
from detector.scoring import Signal, score_signals, verdict_for
from detector.sender import check_sender, domain_age_days
from detector.wording import check_wording
from evaluate import evaluate, in_test_half, load_emails
from evaluate import main as evaluate_main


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


def check_content(html_or_text):
    """Run the link check on an email with this HTML or plain text."""
    is_html = html_or_text.startswith("<")
    body, html = ("", html_or_text) if is_html else (html_or_text, None)
    return check_links(parse_email(make_email("a@x.com", body=body, html=html)))


def link_ids(html_or_text):
    """Return the ids of the link signals."""
    return {signal.id for signal in check_content(html_or_text)}


@pytest.mark.parametrize("content, expected", [
    ('<a href="https://xyz.top">mybank.com</a>', {"link_text_mismatch", "link_unusual_tld"}),
    ("https://microsoft.com.login-check.net", {"link_impersonation"}),
    ("https://paypa1.com", {"link_impersonation"}),
    ("https://micosoft.com", {"link_impersonation"}),
    ("https://аpple.com", {"link_impersonation"}),  # Cyrillic "а"
    ("https://xn--pple-43d.com", {"link_impersonation"}),
    ("https://exаmple-shop.com", {"link_mixed_letters"}),  # Cyrillic "а"
    ("http://192.0.2.10/login", {"link_ip"}),
    ("http://3221225994/login", {"link_ip"}),
    ("https://google.com@evil.net", {"link_at_sign"}),
    ("https://bit.ly/abc", {"link_shortener"}),
    ("http://example.com", {"link_http"}),
])
def test_suspicious_links(content, expected):
    assert link_ids(content) == expected


@pytest.mark.parametrize("content", [
    "https://www.leumi.co.il/x",
    '<a href="https://x.com/pay">Click here</a>',
    '<a href="https://x.com/f">invoice.pdf</a>',
    '<a href="https://x.com/f">archive.zip</a>',
    '<a href="https://x.com/f">support@shop.com</a>',
    '<a href="https://shop.com/a">www.shop.com</a>',
    '<a href="https://shop.us1.list-manage.com/track">shop.com</a>',
    "https://pineapple.com",
    "https://דוגמה.co.il",
    "https://discount-shoes.com",
    "https://www.amazon.de/x",
    "https://about.google/products",
    "https://www.google-analytics.com/collect",
])
def test_ordinary_links(content):
    assert link_ids(content) == set()


@pytest.mark.parametrize("host, org", [
    ("www.paypal.com", None),
    ("taxes.gov.il", None),
    ("apple.google.com", None),  # a real domain of one organization may name another
    ("paypal-secure.com", "PayPal"),
    ("pay-pal.net", "PayPal"),
    ("israel-post-delivery.com", "Israel Post"),
    ("bituach-leumi.info", "Bituach Leumi"),
    ("rnicrosoft.com", "Microsoft"),
    ("leumi-bank.top", "Bank Leumi"),
    ("netfiix-billing.com", None),  # one letter away counts only for the whole name
    ("netfiix.com", "Netflix"),
    ("goggle.com", None),  # one letter away from a short name is too common to flag
])
def test_find_impersonated_org(host, org):
    assert find_impersonated_org(host) == org


@pytest.mark.parametrize("host, mixed", [
    ("exаmple.com", True),  # Cyrillic "а"
    ("xn--exmple-4nf.com", True),
    ("דוגמה.com", False),
    ("shop-привет.com", False),  # two alphabets, but each word uses only one
    ("example.com", False),
])
def test_has_mixed_letters(host, mixed):
    assert has_mixed_letters(host) == mixed


def test_every_known_organization_domain_is_accepted():
    for org in names.ORGS:
        for domain in org["domains"]:
            assert find_impersonated_org("www." + domain) is None
            assert registered_domain("www." + domain) == domain


def test_known_organizations_include_the_required_ones_with_hebrew_names():
    aliases = {org["name"]: org["aliases"] for org in names.ORGS}
    required = {"PayPal", "Microsoft", "Google", "Apple", "Amazon", "Bank Leumi", "Bank Hapoalim",
                "Discount Bank", "Mizrahi Tefahot", "Israel Post"}
    assert required <= aliases.keys()
    assert all(any(not alias.isascii() for alias in aliases[name]) for name in required)
    assert "Discount" not in aliases["Discount Bank"]


def test_broken_link_does_not_hide_others():
    assert "link_ip" in link_ids("http://[::1 http://192.0.2.10/")


def test_ten_bad_links_are_one_signal():
    signals = check_content(" ".join(f"http://192.0.2.{i}/" for i in range(10)))
    assert [s.id for s in signals] == ["link_ip"]


def test_each_impersonated_organization_has_its_own_key():
    signals = check_content("https://paypa1.com https://paypal-login.net https://micosoft.com")
    assert sorted(s.key for s in signals) == ["org:Microsoft", "org:PayPal"]
    assert [(s.points, s.category) for s in signals] == [(35, "links"), (35, "links")]


def test_reason_names_the_domain_and_key_defaults_to_the_id():
    [signal] = check_content("https://bit.ly/abc")
    assert "bit.ly" in signal.reason and signal.key == "link_shortener"
    [signal] = check_content("https://login.microsoft.com.check-here.net")
    assert "check-here.net" in signal.reason and "Microsoft" in signal.reason


def test_reason_has_no_control_characters_and_is_short():
    signals = check_content("https://a\x1b31m." + "a." * 300 + "xyz")
    assert signals and all(s.reason.isprintable() and len(s.reason) < 300 for s in signals)


@pytest.mark.parametrize("url", [
    "https://" + "paypal." * 100_000 + "com",
    "https://" + "a" * 500_000 + ".com",
    "https://xn--" + "a" * 500_000 + ".com",
    "https://a.xn--" + "a" * 500_000,
    "https://" + "а" * 500_000 + ".com",
    " ".join(f"https://paypa1-{i}.example{i}.com" for i in range(5000)),
])
def test_hostile_links_are_checked_quickly(url):
    start = time.perf_counter()
    check_content(f"{url} http://192.0.2.10/")
    check_content(f'<a href="{url}">{url}</a>')
    assert time.perf_counter() - start < 10


@pytest.mark.parametrize("url", [
    "https://xn--.com", "https://xn--999999999999.com", "https://..", "https://a..b",
    "https://%zz", "https://\udcff.com", "https://xn--a-ecp.ru", "https://[v1.x]/",
])
def test_odd_hosts_do_not_crash(url):
    e = parse_email(make_email("a@x.com", body="hi"))
    e.links = [link for link in [parsing.make_link(url, url)] if link]
    check_links(e)


@pytest.mark.parametrize("url, expected", [
    ("https://%70aypa1.com", {"link_impersonation"}),
    ("https://pay\u00adpal-login.com", {"link_impersonation"}),  # soft hyphen
    ("https://pay\u200bpa1.com", {"link_impersonation"}),  # zero-width space
    ("https://pay\ufe0fpa1.com", {"link_impersonation"}),  # variation selector
    ("https://ｐａｙｐａｌ－ｌｏｇｉｎ．ｃｏｍ", {"link_impersonation"}),  # fullwidth
    ("https://192%2e0%2e2%2e10/", {"link_ip"}),
    ("https://192。0。2。10/", {"link_ip"}),
    ("https://192｡0｡2｡10/", {"link_ip"}),
    ("https://b\u00adit.ly/x", {"link_shortener"}),
    ("https://evil。top/", {"link_unusual_tld"}),
    ("https://paypal。com.evil。net", {"link_impersonation"}),
    ("https://paypal.com@evil。top/", {"link_at_sign", "link_unusual_tld"}),
    ("https://paypal.com" + "a" * 5000 + "@evil.top/", {"link_at_sign", "link_unusual_tld"}),
    ("https://pay" + "\u00ad" * 5000 + "pa1.com", {"link_impersonation"}),
])
def test_disguised_hosts_are_read_like_a_browser_reads_them(url, expected):
    assert link_ids(url) == expected
    assert link_ids(f'<a href="{url}">here</a>') == expected


def test_disguised_url_is_kept_as_written():
    url = "https://%70ay\u00adpal。com/x"
    [link] = parse_email(make_email("a@x.com", body=url)).links
    assert (link.url, link.host) == (url, "paypal.com")


@pytest.mark.parametrize("encoded", ["%2f", "%5c", "%40", "%3f", "%23", "%3a", "%20", "%2570"])
def test_host_that_decodes_to_a_forbidden_character_is_not_a_link(encoded):
    assert parsing.make_link(f"https://paypal.com{encoded}evil.com/x") is None
    assert link_ids(f"https://paypal.com{encoded}evil.com http://192.0.2.10/") == {"link_ip"}


@pytest.mark.parametrize("url", [
    "https://a" + "\u0301\u0316" * 200_000 + ".com",
    "https://a" + "%CC%81%CC%96" * 100_000 + ".com",
    "https://a" + "\u0301\u0316" * 200_000 + "@evil.com",
    "https://a" + "\u0301\u00ad\u0316" * 100_000 + ".com",
])
def test_long_run_of_combining_marks_is_checked_quickly(url):
    start = time.perf_counter()
    link_ids(f'<a href="{url}">{url}</a>')
    assert "link_ip" in link_ids(f"{url} http://192.0.2.10/")
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("shown, href, expected", [
    ("paypal.com", "https://x.list-manage.com/t", {"link_text_mismatch"}),
    ("www.leumi.co.il", "https://u1.ct.sendgrid.net/t", {"link_text_mismatch"}),
    ("shop.com", "https://x.list-manage.com/t", set()),
    ("paypal.com\u200f", "https://evil.com", {"link_text_mismatch"}),
    ("pay\u200bpal.com", "https://evil.com", {"link_text_mismatch"}),
    ('"paypal.com"', "https://evil.com", {"link_text_mismatch"}),
    ("\u201cpaypal.com\u201d.", "https://evil.com", {"link_text_mismatch"}),
    ('["paypal.com"]', "https://evil.com", {"link_text_mismatch"}),
    ("'https://paypal.com'", "https://evil.com", {"link_text_mismatch"}),
    ("outlook.com", "https://live.com/x", set()),
    ("youtube.com", "https://youtu.be/x", set()),
    ("outlook.com", "https://google.com/x", {"link_text_mismatch"}),
])
def test_text_that_shows_another_site(shown, href, expected):
    assert link_ids(f'<a href="{href}">{shown}</a>') == expected


@pytest.mark.parametrize("domain", [
    "google.org", "amazon.fr", "amazon.it", "amazon.es", "amazon.com.au", "dhl.de",
    "fedex.co.uk", "wa.me", "youtu.be", "clalit.org.il",
])
def test_added_official_domains(domain):
    assert domain in names.ORG_DOMAINS
    assert link_ids(f"https://www.{domain}/x") == set()


@pytest.mark.parametrize("word", ["here", "Here.", "click", "link", "shop", "co.il"])
def test_one_word_link_text_that_is_only_a_domain_ending_names_no_site(word):
    assert link_ids(f'<a href="https://x.com">{word}</a>') == set()


@pytest.mark.parametrize("first", ["\x01", "\x08", " \x1f "])
def test_control_character_before_a_link_does_not_hide_it(first):
    html = f'<a href="{first}https://paypa1.com">x</a>'
    assert link_ids(html) == {"link_impersonation"}


@pytest.mark.parametrize("mark", ["\u180b", "\u180f", "\U000e0100"])
def test_rare_invisible_marks_in_a_host_are_skipped(mark):
    assert link_ids(f"https://pay{mark}pa1.com") == {"link_impersonation"}


def test_invisible_character_after_a_bracket_is_not_part_of_the_link():
    assert link_ids("(ראה http://bit.ly)\u200f.") == {"link_shortener"}


def sender_ids(sender, **kwargs):
    """Return the ids of the signs found in the sender of an email."""
    return {signal.id for signal in check_sender(parse_email(make_email(sender, **kwargs)))}


@pytest.mark.parametrize("sender, expected", [
    ('"PayPal" <a@paypa1.com>', {"sender_impersonation"}),
    ('"PayPa1 Billing" <a@x.com>', {"sender_impersonation"}),
    ('"PayPal" <paypal.help@gmail.com>', {"sender_impersonation"}),
    ('"Microsoft" <team@outlook.com>', {"sender_impersonation"}),
    ('"בנק לאומי" <a@x.com>', {"sender_impersonation"}),
    ("<info@leumi-bank.top>", {"sender_impersonation"}),
    ("a@exаmple-shop.com", {"sender_mixed_letters"}),  # Cyrillic "а"
    ('"ceo@corp.com" <a@evil.net>', {"sender_name_has_other_address"}),
    ('"Gal Insurance" <service@client-update.top>', {"sender_name_not_in_address"}),
])
def test_suspicious_senders(sender, expected):
    assert sender_ids(sender) == expected


@pytest.mark.parametrize("sender", [
    '"PayPal" <service@paypal.com>', '"PayPal" <service@mail.paypal.com>', '"Google" <no-reply@youtube.com>',
    '"Dana Cohen" <dcohen@corp.com>', '"Support Team" <help@x.com>', '"דנה כהן" <d@x.com>',
    '"dana@corp.com" <dana@mail.corp.com>', '"Dana Cohen" <dana@gmail.com>', "a@x.com",
    "dana@gmail.com <dana@gmail.com>", '"d@icloud.com" <d@icloud.com>',
])
def test_ordinary_senders(sender):
    assert sender_ids(sender) == set()


def test_name_and_domain_that_copy_one_organization_share_a_key():
    signals = check_sender(parse_email(make_email('"PayPal" <a@paypa1.com>')))
    assert [signal.key for signal in signals] == ["org:PayPal"]


@pytest.mark.parametrize("auth, found", [
    ("mx.google.com; dmarc=fail", True), ("mx.google.com; spf=pass; DMARC = FAIL (p=NONE)", True),
    ("mx.google.com; dmarc=pass", False), ("mx.google.com; spf=fail", False),
])
def test_failed_dmarc(auth, found):
    assert ("sender_dmarc_fail" in sender_ids("a@x.com", auth=auth)) == found


@pytest.mark.parametrize("reply_to, found", [
    ("b@y.net", True), ("b@mail.x.com", False), ("a@x.com", False),
])
def test_reply_to(reply_to, found):
    assert ("sender_reply_to_differs" in sender_ids("a@x.com", reply_to=reply_to)) == found


def test_name_that_matches_only_the_links():
    ids = sender_ids('"Gal Insurance" <service@client-update.top>', body="https://galinsurance.co.il")
    assert ids == {"sender_name_not_in_address", "sender_name_matches_links_only"}


@pytest.mark.parametrize("sender, name", [
    ("ceo@corp.com <a@evil.net>", "ceo@corp.com"),
    ("The CEO ceo@corp.com <a@evil.net>", "The CEO ceo@corp.com"),
    ("ceo@corp.com <a@evil.net> (a, b)", "ceo@corp.com (a, b)"),
    ("Smith, ceo@corp.com <a@evil.net>", "Smith, ceo@corp.com"),
    ("ceo@corp.com, CEO <a@evil.net>", "ceo@corp.com, CEO"),
    ('ceo@corp.com "Boss" <a@evil.net>', "ceo@corp.com Boss"),
    ('"Boss" ceo@corp.com <a@evil.net>', "Boss ceo@corp.com"),
    ("<ceo@corp.com> <a@evil.net>", "<ceo@corp.com>"),
    ("ceo@corp.com, a@evil.net", "ceo@corp.com,"),
    ('"ceo@corp.com" <a@evil.net> ((x) <b@corp.com>)', "ceo@corp.com ((x) <b@corp.com>)"),
])
def test_other_address_in_the_sender_does_not_hide_the_real_one(sender, name):
    e = parse_email(f"From: {sender}\r\n\r\nhi".encode())
    assert (e.sender_name, e.sender_address) == (name, "a@evil.net")
    assert "sender_name_has_other_address" in {signal.id for signal in check_sender(e)}


@pytest.mark.parametrize("sender", [
    "PayPal <a@paypa1.com.>", "PayPal Inc. [x] <a@paypa1.com>", "PayPal ( <a@paypa1.com>", '"PayPal <a@paypa1.com>',
    "=?utf-8?b?UGF5UGFs?= x@evil.net <a@evil.net>", '"=?utf-8?b?UGF5UGFs?=" <a@evil.net>', "a@evil.net (PayPal)", 'x@paypal.com "<a@evil.net>',
    "service@paypal.com <a@evil.net>, x@y.com", "Pay_Pal <a@evil.net>", "P.a.y.P.a.l <a@evil.net>",
    "מבנק לאומי <a@evil.net>",
])
def test_unusual_sender_forms_do_not_hide_an_impersonation(sender):
    e = parse_email(f"From: {sender}\r\n\r\nhi".encode())
    assert any(signal.key.startswith("org:") for signal in check_sender(e))


def test_two_different_deceptions_in_the_sender_are_both_reported():
    assert sender_ids('"ceo@corp.com" <a@paypa1.com>') == {"sender_impersonation", "sender_name_has_other_address"}
    keys = {signal.key for signal in check_sender(parse_email(make_email('"service@paypal.com" <a@paypa1.com>')))}
    assert keys == {"org:PayPal"}


def test_second_address_in_the_name_is_checked_too():
    assert "sender_name_has_other_address" in sender_ids('"a@evil.net for ceo@corp.com" <a@evil.net>')


def test_every_reply_to_address_is_checked():
    assert "sender_reply_to_differs" in sender_ids("a@x.com", reply_to="a@x.com, b@evil.net")
    assert "sender_reply_to_differs" in sender_ids("a@x.com", reply_to="b@evil.net, a@x.com")
    e = parse_email(b'From: a@x.com\r\nReply-To: a@x.com "<b@evil.net>\r\n\r\nhi')
    assert "sender_reply_to_differs" in {signal.id for signal in check_sender(e)}


@pytest.mark.parametrize("filler", [" " * 6000, ' x="' + "y" * 6000 + '";'])
def test_long_header_does_not_hide_links_or_attachments(filler):
    html = base64.b64encode(b'<a href="https://paypa1.com">x</a>')
    raw = (b"From: a@x.com\r\nContent-Type: multipart/mixed;" + filler.encode() + b"boundary=B;" + filler.encode()
           + b"\r\n\r\n--B\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" + html
           + b"\r\n--B\r\nContent-Disposition: attachment;" + filler.encode() + b"filename=evil.exe;" + filler.encode()
           + b"\r\n\r\nhi\r\n--B--\r\n")
    e = parse_email(raw)
    assert "paypa1.com" in [link.host for link in e.links]
    assert "evil.exe" in [attachment.filename for attachment in e.attachments]


@pytest.mark.parametrize("header", [
    "Content-Type: a{}b", "Content-Type: text/html;{}x", "Content-Type: text/html; a{}b", "Content-Type: text/html; a={}b",
    'Content-Type: text/html; a="{}', "Content-Type: text/html ({}", "Subject: a{}b", "From: a{}b", "Reply-To: a{}b",
    "Authentication-Results: dmarc{}b",
])
@pytest.mark.parametrize("filler", [" " * 90_000, "\t " * 45_000, " /" * 45_000, " (a)" * 20_000, "\\ " * 45_000])
def test_repeated_characters_in_a_header_are_read_quickly(header, filler):
    start = time.perf_counter()
    check_sender(parse_email(f"From: a@x.com\r\n{header.format(filler)}\r\n\r\nhi".encode()))
    assert time.perf_counter() - start < 0.5


def test_huge_structure_header_is_refused():
    with pytest.raises(InvalidEmail):
        parse_email(b"From: a@x.com\r\nContent-Type: text/plain; x=" + b"(" * 1_000_000 + b"\r\n\r\nhi")


@pytest.mark.parametrize("value", [";" * 90_000, '"' * 90_000, '";' * 45_000, "(" * 90_000, "a=b;" * 20_000, "a*0*=b;" * 10_000])
@pytest.mark.parametrize("name", ["Content-Type: text/plain; ", "Content-Disposition: attachment; ", "Subject: "])
def test_hostile_header_is_read_quickly(name, value):
    start = time.perf_counter()
    parse_email(f"From: a@x.com\r\n{name}{value}\r\n\r\nhi".encode())
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("filler", ["\u200b" * 6000, "=?utf-8?q?=E2=80=8B?= " * 600])
def test_filler_does_not_hide_the_name_or_the_subject(filler):
    e = parse_email(f"From: {filler}PayPal {filler}<a@evil.net>\r\nSubject: {filler}urgent {filler}\r\n\r\nhi".encode())
    assert "sender_impersonation" in {signal.id for signal in check_sender(e)}
    assert [signal.id for signal in check_wording(e)] == ["wording_pressure"]


@pytest.mark.parametrize("subject, expected", [
    ("=?utf-8?b?16nXnNeV150=?=", "שלום"), ("=?UTF-8?Q?a_b=3Dc?= d", "a b=c d"),
    ("=?utf-8?b?16k=?=\r\n =?utf-8?b?15w=?=", "של"),
    ("=?utf-8?b?1w==?= =?utf-8?b?qQ==?=", "ש"),  # one letter split between two parts
    ("=?windows-1255?q?=F9=EC?=", "של"), ("=?no-such?q?abc?=", "abc"), ("=?utf-8?b?A?= =?utf-8?b?YWJj?=", "abc"),
    ("1 =? 2 ?= 3", "1 =? 2 ?= 3"),
])
def test_encoded_subject_is_decoded(subject, expected):
    assert parse_email(f"From: a@x.com\r\nSubject: {subject}\r\n\r\nhi".encode()).subject == expected


@pytest.mark.parametrize("value, expected", [
    ('filename="=?utf-8?b?ZXZpbC5leGU=?="', "evil.exe"), ("filename*=utf-8''%D7%A9.exe", "ש.exe"),
    ("filename*0=evil.;\r\n filename*1=exe", "evil.exe"), ('filename="a (1).exe"', "a (1).exe"),
    ("filename=setup(v2.exe)", "setup(v2.exe)"), (r'filename="C:\\a.exe"', r"C:\a.exe"),
])
def test_attachment_name_is_decoded(value, expected):
    e = parse_email(f"From: a@x.com\r\nContent-Disposition: attachment; {value}\r\n\r\nhi".encode())
    assert [attachment.filename for attachment in e.attachments] == [expected]


@pytest.mark.parametrize("header", [
    "Content-Disposition: attachment; filename*0=a; filename=b; filename*=c",
    "Content-Type: text/plain; charset*0=a; charset*=utf-8''x", "Content-Type: multipart/mixed; boundary*0=a; boundary*=b",
    "Content-Disposition: attachment; filename*" + "1" * 5000 + "=a", "Content-Disposition: attachment; filename*=punycode''%ff%fe",
    "Content-Disposition: attachment; filename*\u00b2=a", "Content-Type:", "Content-Disposition: ;;=;*=;", 'Content-Type: a/b; name="\\',
])
def test_broken_structure_header_does_not_crash(header):
    parse_email(f"From: a@x.com\r\n{header}\r\n\r\nhi".encode())


@pytest.mark.parametrize("boundary", ['"B" (c)', "B (c)", '(c)"B"', '"B" ((c) ")', "B; x=(;)", '"B"; x="'])
def test_boundary_is_found_next_to_comments(boundary):
    e = parse_email(f"From: a@x.com\r\nContent-Type: multipart/mixed; boundary={boundary}\r\n\r\n"
                    "--B\r\nContent-Disposition: attachment; filename=e.exe\r\n\r\nhi\r\n--B--\r\n".encode())
    assert [attachment.filename for attachment in e.attachments] == ["e.exe"]


@pytest.mark.parametrize("written, real", [(r'"a\\b"', r"a\b"), (r"a\b", r"a\b"), (r'"a\"b"', 'a"b'), ("'a'", "'a'"),
                                           ('"a;b c"', "a;b c"), ('"a  b"', "a  b"), ("a(c)", "a")])
def test_strange_boundary_does_not_hide_the_parts(written, real):
    e = parse_email(f"From: a@x.com\r\nContent-Type: multipart/mixed; boundary={written}\r\n\r\n--{real}\r\n"
                    f"Content-Disposition: attachment; filename=e.exe\r\n\r\nhi\r\n--{real}--\r\n".encode())
    assert [attachment.filename for attachment in e.attachments] == ["e.exe"]


@pytest.mark.parametrize("headers", [
    "Content-Type: text/html\r\nContent-Transfer-Encoding: base64 x", "Content-Type: text/html charset=utf-8",
    "Content-Type: text / html", "Content-Type: text/html(x)", "Content-Type: TEXT/HTML ;charset=utf-8",
])
def test_loosely_written_headers_do_not_hide_links(headers):
    body = b'<a href="https://paypa1.com">x</a>'
    body = base64.b64encode(body) if "base64" in headers else body
    e = parse_email(b"From: a@x.com\r\n" + headers.encode() + b"\r\n\r\n" + body)
    assert [link.host for link in e.links] == ["paypa1.com"]


def test_charset_next_to_a_comment_is_used():
    raw = "From: a@x.com\r\nContent-Type: text/plain; charset=windows-1255 (Hebrew)\r\n\r\nהזן סיסמה"
    assert parse_email(raw.encode("windows-1255")).text == "הזן סיסמה"


@pytest.mark.parametrize("word", ["=?utf-7?q?+2AA-?=", "=?unicode_escape?q?=5Cud800?="])
def test_decoded_text_can_always_be_saved(word):
    raw = f"From: {word} <a@x.com>\r\nSubject: {word}\r\nContent-Disposition: attachment; filename=\"{word}\"\r\n\r\nhi"
    e = parse_email(raw.encode())
    (e.sender_name + e.subject + e.attachments[0].filename).encode()


@pytest.mark.parametrize("sender", [
    '"PayPal" <a@evil.net> "<service@paypal.com>', "<a@evil.net> (<service@paypal.com>",
    'a@evil.net "service@paypal.com" (', '"PayPal" <a@evil.net>, <service@paypal.com>', "a@evil.net (<service@paypal.com>)",
])
def test_decoy_address_after_the_real_one_is_not_used(sender):
    assert parse_email(f"From: {sender}\r\n\r\nhi".encode()).sender_address == "a@evil.net"


def test_long_name_with_many_links_is_checked_quickly():
    name = " ".join(f"word{chr(97 + i % 26)}{chr(97 + i // 26 % 26)}{chr(97 + i // 676)}" for i in range(12_000))
    links = " ".join(f"http://site{i}.com" for i in range(10_000))
    e = parse_email(f"From: {name} <a@evil.net>\r\n\r\n{links}".encode())
    start = time.perf_counter()
    check_sender(e)
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("value", ['a="' + ";" * 95_000, 'charset="' + ";" * 95_000 + '"', "a=b;" * 24_000])
def test_many_hostile_parts_are_read_quickly(value):
    parts = "".join(f"--B\r\nContent-Type: text/plain; x={i}; {value}\r\n\r\nhi\r\n" for i in range(10))
    start = time.perf_counter()
    parse_email(("From: a@x.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + parts).encode())
    assert time.perf_counter() - start < 3


def test_comment_in_a_structure_header_does_not_hide_the_body():
    body = base64.b64encode(b'<a href="https://paypa1.com">x</a>')
    e = parse_email(b"From: a@x.com\r\nContent-Type: text/html ((x) y); charset=utf-8\r\n"
                    b"Content-Transfer-Encoding: base64 (x)\r\n\r\n" + body)
    assert [link.host for link in e.links] == ["paypa1.com"]


def test_hebrew_headers_written_without_encoding_are_read():
    e = parse_email("From: בנק לאומי <a@x.com>\r\nSubject: הודעה דחופה\r\n\r\nhi".encode())
    assert (e.sender_name, e.sender_address, e.subject) == ("בנק לאומי", "a@x.com", "הודעה דחופה")
    assert {signal.id for signal in check_sender(e)} == {"sender_impersonation"}


@pytest.mark.parametrize("name", ["a " * 45_000, "a@" * 45_000, "(" * 90_000, "=?utf-8?q?a?= " * 6_000])
def test_very_long_sender_is_checked_quickly(name):
    start = time.perf_counter()
    e = parse_email(b"From: " + name.encode() + b" <a@evil.net>\r\nSubject: " + name.encode() + b"\r\n\r\nhi")
    check_sender(e)
    assert time.perf_counter() - start < 5


def test_organization_name_without_an_address_is_suspicious():
    e = parse_email(b'From: "PayPal" <>\r\n\r\nhi')
    assert {signal.id for signal in check_sender(e)} == {"sender_impersonation"}


def test_text_without_a_sender_gives_no_sender_signs():
    assert check_sender(parse_email(b"just some text")) == []


@pytest.fixture
def rdap(monkeypatch):
    """Replace the network. The test sets "answer", and "requests" records what was asked for."""
    class FakeRdap:
        answer = None
        requests = []
        names = []

    def fake_urlopen(request, timeout):
        """Return or raise the prepared answer."""
        fake.requests.append((request.full_url, timeout))
        fake.names.append(request.get_header("User-agent"))
        if isinstance(fake.answer, Exception):
            raise fake.answer
        return io.BytesIO(fake.answer)

    fake = FakeRdap()
    fake.requests, fake.names = [], []
    sender.ask_registry_once.cache_clear()
    monkeypatch.setattr(sender, "urlopen", fake_urlopen)
    yield fake
    sender.ask_registry_once.cache_clear()


def registered_days_ago(days):
    """Build a registry answer for a domain of this age."""
    date = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days, hours=1)
    return json.dumps({"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                                  {"eventAction": "registration", "eventDate": date.isoformat()}]}).encode()


def test_domain_age_is_read_and_remembered(rdap):
    rdap.answer = registered_days_ago(5)
    assert (domain_age_days("new.com"), domain_age_days("new.com")) == (5, 5)
    assert rdap.requests == [("https://rdap.org/domain/new.com", 3)]


def test_registry_is_asked_with_our_own_name(rdap):
    rdap.answer = registered_days_ago(5)
    domain_age_days("new.org")
    assert rdap.names == ["rdap-client/1.0"]  # the registry of .org refuses the default name of Python


@pytest.mark.parametrize("answer", [
    TimeoutError(), RecursionError(), OSError("no network"), b"not json", b"[]", b"{}", b'{"events": [{"eventAction": "registration"}]}',
    b'{"events": [{"eventAction": "registration", "eventDate": "soon"}]}',
])
def test_domain_age_is_unknown_without_a_good_answer(rdap, answer):
    rdap.answer = answer
    assert domain_age_days("some.com") is None


def test_failed_lookup_is_tried_again_next_time(rdap):
    rdap.answer = TimeoutError()
    assert domain_age_days("some.com") is None
    rdap.answer = registered_days_ago(40)
    assert domain_age_days("some.com") == 40


def test_slow_registry_does_not_hold_a_scan(monkeypatch):
    is_over = threading.Event()

    class SlowAnswer(io.BytesIO):
        def read(self, size=-1):
            """Send nothing until the test is over."""
            is_over.wait(3)
            return b"{}"

    monkeypatch.setattr(sender, "urlopen", lambda url, timeout: SlowAnswer())
    monkeypatch.setattr(sender, "LOOKUP_SECONDS", 0.2, raising=False)
    start = time.perf_counter()
    assert domain_age_days("slow.com") is None
    assert time.perf_counter() - start < 1
    is_over.set()


def test_shared_dates_are_used_before_the_registry(rdap, monkeypatch):
    class SharedDates(dict):
        set = dict.__setitem__

    shared = SharedDates({"known.com": datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=9, hours=1)})
    monkeypatch.setattr(sender, "shared_dates", shared, raising=False)
    rdap.answer = registered_days_ago(5)
    assert (domain_age_days("known.com"), domain_age_days("new.com"), domain_age_days("new.com")) == (9, 5, 5)
    assert [url for url, _ in rdap.requests] == ["https://rdap.org/domain/new.com"]
    del shared["new.com"]  # a date that the shared cache dropped is not kept by the server
    domain_age_days("new.com")
    assert len(rdap.requests) == 2


@pytest.mark.parametrize("domain", ["evil.com/../x", "evil.com?x=1", "a b.com", "", "localhost", "a" * 300 + ".com", "10.0.0.12"])
def test_invalid_domain_is_never_sent(rdap, domain):
    assert domain_age_days(domain) is None
    assert rdap.requests == []


def wording(text, subject="Hello"):
    """Return the id and the tags of the wording sign in a text, or None."""
    signals = check_wording(parse_email(make_email("a@x.com", subject=subject, body=text)))
    assert len(signals) <= 1
    return (signals[0].id, signals[0].tags) if signals else None


@pytest.mark.parametrize("text, expected", [
    ("Please confirm your password", ("wording_request", {"credentials"})),
    ("הזן סיסמה", ("wording_request", {"credentials"})),
    ("נא לעדכן את פרטי כרטיס האשראי שלך", ("wording_request", {"credentials"})),
    ("Your password has expired, please update it", ("wording_request_with_pressure", {"credentials"})),
    ("Kindly wire the agreed funds", ("wording_request", {"money"})),
    ("Download the attached file", ("wording_request", {"open_file"})),
    ("Final notice: act within 24 hours", ("wording_pressure", set())),
    ("החשבונית תיחסם תוך 12 שעות", ("wording_pressure", set())),
    ("Buy gift cards today and don't tell anyone", ("wording_request_with_pressure", {"money"})),
    ("Buy gift cards today and don’t tell anyone", ("wording_request_with_pressure", {"money"})),
    ("הפוליסה תבוטל היום. הזן סיסמה", ("wording_request_with_pressure", {"credentials"})),
    ("זכית! שלחו מספר תעודת זהות", ("wording_request_with_pressure", {"credentials"})),
    ("Click here to reset your password. Your account will expire today",
     ("wording_request_with_pressure", {"credentials"})),
    ("Verify your accounts within 24h", ("wording_request_with_pressure", {"credentials"})),
    ("Log into your account within 1 hour", ("wording_request_with_pressure", {"credentials"})),
    ("If you do not confirm your password within 24hrs it will be locked",
     ("wording_request_with_pressure", {"credentials"})),
    ("Why not ask him? Send your password", ("wording_request", {"credentials"})),
    ("If you see this urgent notice", ("wording_pressure", set())),
    ("We noticed unusual activity", ("wording_pressure", set())),
    ("לחץ כאן לעדכון פרטי האשראי", ("wording_request", {"credentials"})),
    ("נדרש אימות סיסמה תוך שעה", ("wording_request_with_pressure", {"credentials"})),
    ("לאימות החשבון", ("wording_request", {"credentials"})),
    ("עדכן את הפרטים שלך", ("wording_request", {"credentials"})),
    ("הקלד את הסיסמה", ("wording_request", {"credentials"})),
    ("ולחשבון שלך הזן קוד", ("wording_request", {"credentials"})),
    ("Please pay the attached invoice", ("wording_request", {"money"})),
])
def test_suspicious_wording(text, expected):
    assert wording(text) == expected


@pytest.mark.parametrize("text", [
    "Lunch on Tuesday?", "Thank you, your payment was received", "Your order has shipped", "",
    "המסמך אשר נשלח אליך", "תודה, התשלום התקבל", "נתראה מחר, באמת תודה על הכול",
    "כאשר את פותחת את החשבון", "שלחו לי מחשבון", "We will never ask you to send your password. If you notice suspicious activity call us.",
    "לעולם לא נבקש ממך לשלוח סיסמה. אם תזהה פעילות חשודה התקשר אלינו", "See https://shop.co.il/account/update",
    "Confirm if you can come to the big family dinner. My password manager is great",
])
def test_ordinary_wording(text):
    assert wording(text) is None


@pytest.mark.parametrize("text", [
    "con\u200bfirm your pass\u00adword", "CONFIRM\nYOUR\nPASSWORD", "confirm your p\u0430ssw0rd",  # Cyrillic "а", zero
    "הזן סִיסְמָה", "ｃｏｎｆｉｒｍ your password",
])
def test_disguised_wording_is_read(text):
    assert wording(text) == ("wording_request", {"credentials"})


def test_request_allows_five_words_between_but_not_six():
    assert wording("confirm one two three four five password")
    assert wording("confirm one two three four five six password") is None


@pytest.mark.parametrize("text, tag", [
    ("Please review the attached document within 7 days.", "open_file"),
    ("Your statement is ready. Sign in to your account to view it. If you notice unusual activity, contact us.",
     "credentials"),
    ("You can view the invoice in your account. Don't miss our last chance sale!", "open_file"),
    ("If you see any unusual activity, sign in to your account.", "credentials"),
    ("Can you send me the invoice?", None),
])
def test_ordinary_business_mail_gets_at_most_a_weak_sign(text, tag):
    assert wording(text) == (("wording_request", {tag}) if tag else None)


def test_wording_in_the_subject_counts():
    assert wording("Enter your password", subject="Urgent")[0] == "wording_request_with_pressure"


def test_wording_reason_quotes_what_was_found():
    signal = check_wording(parse_email(b"Confirm your password within 24 hours"))[0]
    assert '"Confirm" and "password"' in signal.reason and '"within 24 hours"' in signal.reason


@pytest.mark.parametrize("text", ["confirm your " * 200_000, "confirm password " * 200_000, "a" * 3_000_000,
                                  "within " * 400_000, "\u200b" * 3_000_000, "\ufdfa" * 300_000])
def test_long_repetitive_text_is_fast(text):
    raw = b"From: a@x.com\r\n\r\nhi " + text.encode()
    start = time.perf_counter()
    check_wording(parse_email(raw))
    assert time.perf_counter() - start < 5


def make_zip(*filenames, locked=False):
    """Build a ZIP file with small text files. A locked one is marked as needing a password."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for filename in filenames:
            archive.writestr(filename, "hi")
    raw = bytearray(data.getvalue())
    if locked:
        raw[6] |= 1  # the flags of the first file, next to its content
        raw[raw.index(b"PK\x01\x02") + 8] |= 1  # the same flags in the list of files
    return bytes(raw)


def file_ids(filename, data=b"hi"):
    """Return the ids of the signs found in one attached file."""
    return [signal.id for signal in check_attachments(parse_email(make_email("a@x.com", attachments=[(filename, data)])))]


OLD_OFFICE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


@pytest.mark.parametrize("filename, data, expected", [
    ("invoice.pdf.exe", b"MZ", "file_double_extension"),
    ("invoice.pdf          .exe", b"MZ", "file_double_extension"),
    ("INVOICE.PDF.EXE", b"MZ", "file_double_extension"),
    ("invoice.pdf.exe. ", b"MZ", "file_double_extension"),  # Windows ignores the end
    ("invoice\u202efdp.exe", b"MZ", "file_reversed_name"),
    ("invoice.pdf", b"MZ\x90\x00", "file_disguised_program"),
    ("invoice", b"MZ\x90\x00", "file_disguised_program"),
    ("run.js", b"hi", "file_runs_code"), ("setup.exe", b"MZ", "file_runs_code"), ("setup.v2.exe", b"MZ", "file_runs_code"),
("invoice.pdf.com", b"hi", "file_double_extension"), ("run.com", b"MZ\x90\x00", "file_disguised_program"),
    ("run.j\u200bs", b"hi", "file_runs_code"), ("disk.iso", b"hi", "file_runs_code"),
    ("report.docm", b"hi", "file_macros"), ("report.doc", OLD_OFFICE + "_VBA_PROJECT".encode("utf-16-le"), "file_macros"),
    ("report.doc", make_zip("word/vbaProject.bin"), "file_macros"),
    ("login.html", b"hi", "file_html"), ("invoice.pdf.htm", b"hi", "file_html"),
    ("logo.svg", b"<svg><SCRIPT>1</SCRIPT></svg>", "file_html"),
    ("logo.svg", b"<svg onload = 'x()'>", "file_html"), ("logo.svg", "<svg><script>".encode("utf-16"), "file_html"),
    ("run.exe\x01", b"MZ", "file_runs_code"), ("run.exe" + "\u200b" * 500 + " " * 500, b"MZ", "file_runs_code"),
    ("invoice.pdf" + " " * 500 + ".exe", b"MZ", "file_double_extension"),
    ("a.zip", make_zip("a.txt", locked=True), "file_locked_zip"),
    ("a.dat", make_zip("a.txt", locked=True), "file_locked_zip"),
    ("a.zip", make_zip("docs/a.txt", "docs/invoice.pdf.exe"), "file_double_extension"),
    ("a.zip", make_zip("run.vbs", locked=True), "file_runs_code"),
])
def test_risky_attachments(filename, data, expected):
    assert file_ids(filename, data) == [expected]


@pytest.mark.parametrize("filename, data", [
    ("invoice.pdf", b"%PDF-1.7"), ("report.v2.docx", make_zip("word/document.xml")), ("a.zip", make_zip("a.txt")),
    ("a.zip", make_zip("a.txt")[:-9]), ("a.zip", b"PK\x03\x04"), ("a.zip", b""), ("logo.svg", b"<svg/>"),
    ("report.doc", OLD_OFFICE), ("photo.jpg", b"\xff\xd8"), ("קורות חיים.pdf", b"%PDF"), ("חשבונית\u200f.pdf", b"%PDF"),
    ("invite.ics", b"BEGIN:VCALENDAR"), ("README", b"hi"),
    ("list.csv", b"MZ,Mozambique"), ("Your order at amazon.com", b"hi"), ("a.zip", make_zip("site/www.example.com")), ("book.epub", make_zip("a.xhtml", "b.html")), ("logo.svg", b"<svg><path id='only'/></svg>"),
])
def test_ordinary_attachments(filename, data):
    assert file_ids(filename, data) == []


@pytest.mark.parametrize("headers", [
    "Content-Disposition: attachment; filename=a.pdf; filename*=utf-8''run.exe",
    "Content-Disposition: attachment; filename=run.exe; filename*=utf-8''a.pdf",
    "Content-Type: application/pdf; name=run.exe\r\nContent-Disposition: attachment; filename=a.pdf",
    "Content-Disposition: attachment; filename=a.pdf; filename=run.exe",
    "Content-Disposition: attachment; filename=a.pdf\r\nContent-Disposition: attachment; filename=run.exe",
    "Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=run.exe",
    "Content-Type: message/rfc822; name=run.exe", "Content-Type: message/delivery-status; name=run.exe",
    "Content-Type: message/global; name=a.eml; name=run.exe",
])
def test_every_name_of_a_file_is_checked(headers):
    e = parse_email(f"From: a@x.com\r\n{headers}\r\n\r\nhi".encode())
    assert [signal.id for signal in check_attachments(e)] == ["file_runs_code"]


def test_attached_page_without_a_name_is_found():
    e = parse_email(b"From: a@x.com\r\nContent-Type: text/html\r\nContent-Disposition: attachment\r\n\r\nhi")
    assert [signal.id for signal in check_attachments(e)] == ["file_html"]


def test_attachment_reason_names_the_file():
    e = parse_email(make_email("a@x.com", attachments=[("a.zip", make_zip("run.vbs")), ("ab\u202efdp.exe", b"MZ")]))
    first, second = [signal.reason for signal in check_attachments(e)]
    assert "run.vbs" in first and "a.zip" in first
    assert "abfdp.exe" in second and "\u202e" not in second


def test_large_zip_is_checked_quickly():
    data = make_zip(*[f"{i}.txt" for i in range(30_000)])
    e = parse_email(make_email("a@x.com", attachments=[("a.zip", data)]))
    start = time.perf_counter()
    assert check_attachments(e) == []
    assert time.perf_counter() - start < 3


def test_unlisted_company_example():
    raw = make_email('"Gal Insurance" <service@client-update.top>', reply_to="collect@another.net",
                     body="הפוליסה תבוטל היום. הזן סיסמה: http://192.0.2.10/login")
    r = analyze(raw, network=False)
    assert (r.score, r.verdict, r.attack) == (95, "Likely phishing", "Credential theft")


def test_same_deception_counts_once():
    r = analyze(make_email('"PayPal" <a@paypa1.com>', body="https://paypa1.com"), network=False)
    assert r.score == 35


def test_same_sign_counts_once():
    signals = [Signal("link_ip", "link", "first"), Signal("link_ip", "link", "second"), Signal("link_http", "link", "x")]
    score, counted = score_signals(signals)
    assert score == 40 and [signal.reason for signal in counted] == ["first", "x"]


@pytest.mark.parametrize("sender, body", [
    ("a@x.com", "https://paypa1.com https://arnazon.com https://rnicrosoft.com"),
    ('"PayPal" <a@arnazon.com>', "hi"), ("a@\u0430bcde.com", "https://\u0430bcde.com"),  # Cyrillic "а"
    ("a@\u0430bcde.com", "https://www.\u0430bcde.com"),
])
def test_one_kind_of_sign_or_deception_counts_once(sender, body):
    raw = f"From: {sender}\r\n\r\n{body}".encode()
    assert analyze(raw, network=False).score == 35


@pytest.mark.parametrize("body", ["https://arnazon.com https://paypa1.com", "https://paypa1.com https://arnazon.com"])
def test_score_does_not_depend_on_the_order_of_links(body):
    assert analyze(make_email('"PayPal" <a@x.com>', body=body), network=False).score == 70


def test_strongest_sign_of_one_deception_is_kept():
    weak, strong = Signal("link_http", "link", "weak", "same"), Signal("link_ip", "link", "strong", "same")
    assert score_signals([weak, strong]) == (35, [strong])


def test_score_stops_at_100_and_strongest_reason_is_first():
    ids = ["link_ip", "file_reversed_name", "link_at_sign"]
    score, counted = score_signals([Signal(id, "x", id) for id in ids])
    assert score == 100 and counted[0].id == "file_reversed_name"


@pytest.mark.parametrize("score, verdict", [
    (0, "No significant suspicion found"), (29, "No significant suspicion found"),
    (30, "Suspicious, worth checking"), (59, "Suspicious, worth checking"),
    (60, "Likely phishing"), (100, "Likely phishing"),
])
def test_verdict_boundaries(score, verdict):
    assert verdict_for(score) == verdict


def test_wording_alone_is_only_suspicious():
    r = analyze("Confirm your password within 24 hours".encode(), network=False)
    assert (r.score, r.verdict) == (30, "Suspicious, worth checking")
    assert r.advice == "Verify with the sender through a channel you already trust."


def test_body_only_lists_what_was_not_checked():
    r = analyze(b"hello there", network=False)
    assert {"Sender", "Attachments"} <= set(r.not_checked)
    assert r.attack is None and r.advice == "No action needed, but stay alert."


@pytest.mark.parametrize("sender, body, attachments, attack", [
    ("a@x.com", "hi", [("run.js", b"hi")], "Malicious attachment"),
    ("a@x.com", "hi", [("a.docm", b"hi")], None),
    ('"PayPal" <a@x.com>', "Confirm your password", [("run.js", b"hi")], "Malicious attachment"),
    ("a@x.com", "Confirm your password http://192.0.2.1/", [], "Credential theft"),
    ("a@x.com", "Confirm your password http://bit.ly/a", [], None),
    ("a@x.com", "Buy gift cards today, it is urgent", [], "Payment fraud"),
    ('"PayPal" <a@x.com>', "Buy gift cards", [], "Payment fraud"),
    ("a@x.com", "Buy gift cards", [], None),
    ('"PayPal" <a@x.com>', "hi", [], "Impersonation"),
    ("a@x.com", "http://paypa1.com", [], None),
])
def test_attack_name(sender, body, attachments, attack):
    assert analyze(make_email(sender, body=body, attachments=attachments), network=False).attack == attack


def test_missing_authentication_is_not_checked():
    assert "Sender authentication" in analyze(make_email("a@x.com"), network=False).not_checked
    assert "Sender authentication" in analyze(make_email("a@x.com", auth="x.com; spf=pass"), network=False).not_checked
    r = analyze(make_email("a@x.com", auth="mx.x.com; dmarc=pass"), network=False)
    assert "Sender authentication" not in r.not_checked


@pytest.mark.parametrize("age, is_new, is_checked", [(30, True, True), (31, False, True), (None, False, False)])
def test_new_domain(monkeypatch, age, is_new, is_checked):
    monkeypatch.setattr(sender, "domain_age_days", lambda domain: age)
    r = analyze(make_email("a@mail.x.com"))
    assert ("sender_new_domain" in {signal.id for signal in r.signals}) == is_new
    assert ("Domain age" not in r.not_checked) == is_checked


def test_domain_age_is_not_checked_offline(monkeypatch):
    monkeypatch.setattr(sender, "domain_age_days", lambda domain: pytest.fail("used the network"))
    assert "Domain age" in analyze(make_email("a@x.com"), network=False).not_checked


def test_sender_flagged_before():
    asked = []
    r = analyze(make_email("A@X.com"), network=False, flagged_before=lambda address: asked.append(address) or True)
    assert (r.score, asked) == (20, ["a@x.com"])
    assert analyze(make_email("a@x.com"), network=False, flagged_before=lambda address: False).score == 0


def test_failing_check_does_not_stop_the_others(monkeypatch):
    def fail(email):
        raise RuntimeError("broken")
    monkeypatch.setitem(detector.CHECKS, "Links", fail)
    r = analyze(make_email("a@x.com", body="Confirm your password http://192.0.2.1/"), network=False)
    assert "Links" in r.not_checked and r.score == 10


@pytest.mark.parametrize("name", [b"", b"PayPal Support"])
def test_sender_without_an_address_is_not_checked(name):
    r = analyze(b"From: " + name + b"\r\nSubject: hi\r\n\r\nhello", network=False)
    assert "Sender" in r.not_checked


def test_result_as_dictionary():
    result = analyze(make_email("a@x.com", body="Confirm your password"), network=False).to_dict()
    assert result["signals"][0].keys() == {"id", "category", "points", "reason"}
    assert json.loads(json.dumps(result))["score"] == 10


def test_command_line(tmp_path, capsys):
    path = tmp_path / "mail.eml"
    path.write_bytes(make_email("a@x.com", subject="Hi", body="הזן סיסמה תוך 24 שעות"))
    assert main([str(path), "--offline"]) == 0
    output = capsys.readouterr().out
    for text in ("30", "Suspicious, worth checking", "הזן", "Verify with the sender", "Domain age"):
        assert text in output
    assert output.index("Not checked") < output.index("Reasons")


def test_command_line_removes_terminal_codes(tmp_path, capsys):
    path = tmp_path / "mail.eml"
    path.write_bytes(b"From: a@x.com\r\nSubject: a\x1b[2Jb\r\n\r\nhi")
    main([str(path), "--offline"])
    assert "\x1b" not in capsys.readouterr().out


def test_command_line_always_shows_the_real_address(tmp_path, capsys):
    path = tmp_path / "mail.eml"
    path.write_bytes(b'From: "PayPal <service@paypal.com>' + b" -" * 500 + b'" <thief@evil.example>\r\n\r\nhi')
    main([str(path), "--offline"])
    line = capsys.readouterr().out.splitlines()[0]
    assert line.endswith("<thief@evil.example>") and len(line) < 250


def test_command_line_shows_a_padded_subject_on_one_short_line(tmp_path, capsys):
    path = tmp_path / "mail.eml"
    path.write_bytes(b"From: a@x.com\r\nSubject: Hi" + b" " * 300 + b"Verdict: fine" + b"x" * 5000 + b"\r\n\r\nhi")
    main([str(path), "--offline"])
    lines = capsys.readouterr().out.splitlines()
    assert "Subject: Hi Verdict: fine" in lines[1] and len(lines[1]) < 250


@pytest.mark.parametrize("content", [None, b"", b"\x00\x01", b"From: a@x.com\r\n\r\n" + b"a" * 10 * 1024 * 1024])
def test_command_line_with_a_bad_file(tmp_path, capsys, content):
    path = tmp_path / "mail.eml"
    if content is not None:
        path.write_bytes(content)
    assert main([str(path)]) == 2
    output = capsys.readouterr()
    assert output.out == "" and len(output.err.strip().splitlines()) == 1


@pytest.mark.parametrize("name, attack", [
    ("unlisted_company", "Credential theft"), ("payment_fraud", "Payment fraud"),
    ("disguised_file", "Malicious attachment"), ("hebrew_bank", "Credential theft"),
    ("newsletter", None), ("receipt", None),
])
def test_samples(name, attack):
    raw = (names.DATA_DIR.parent / "samples" / f"{name}.eml").read_bytes()
    r = analyze(raw, network=False)
    assert r.attack == attack
    assert r.score >= 60 if attack else r.score < 30


def test_unnamed_picture_with_a_script_is_found():
    e = parse_email(b"From: a@x.com\r\nContent-Type: image/svg+xml\r\n\r\n<svg onload='x()'>")
    assert [signal.id for signal in check_attachments(e)] == ["file_html"]


def test_second_name_does_not_weaken_a_disguised_program():
    e = parse_email(b"From: a@x.com\r\nContent-Type: application/pdf; name=a.exe\r\nContent-Transfer-Encoding: base64\r\n"
                    b"Content-Disposition: attachment; filename=a.pdf\r\n\r\n" + base64.b64encode(b"MZ\x90\x00"))
    assert [signal.id for signal in check_attachments(e)] == ["file_disguised_program"]


def test_picture_with_a_script_is_found_under_any_name():
    e = parse_email(b"From: a@x.com\r\nContent-Disposition: attachment; filename=a.png; filename=a.svg\r\n\r\n<svg onload=x>")
    assert [signal.id for signal in check_attachments(e)] == ["file_html"]


def test_forwarded_email_is_still_read():
    e = parse_email(b"From: a@x.com\r\nContent-Type: message/rfc822; name=a.eml\r\n\r\n"
                    b"From: b@y.com\r\n\r\nhttp://192.0.2.1/")
    assert [link.host for link in e.links] == ["192.0.2.1"] and check_attachments(e) == []


def test_long_names_do_not_fill_the_memory():
    data = make_zip(*[f"{i}.txt" for i in range(3_000)], "run.vbs")
    e = parse_email(make_email("a@x.com", attachments=[("a.zip", data)]))
    e.attachments[0].filename = "a" * 90_000 + ".zip"
    tracemalloc.start()
    signal = check_attachments(e)[0]
    used = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert used < 20_000_000
    assert "run.vbs" in signal.reason and len(signal.reason) < 400


def test_long_names_inside_a_zip_are_checked_quickly():
    data = make_zip(*[f"{i}" + "\ufdfa" * 21_000 for i in range(50)])
    e = parse_email(make_email("a@x.com", attachments=[("a.zip", data)]))
    start = time.perf_counter()
    check_attachments(e)
    assert time.perf_counter() - start < 2


@pytest.fixture
def database(tmp_path):
    """Return the path of a temporary history file."""
    return tmp_path / "scans.db"


@pytest.fixture
def postgres_url():
    """Return the address of an empty Postgres database. The test is skipped when there is none."""
    url = os.environ.get("TEST_DATABASE_URL") or pytest.skip("TEST_DATABASE_URL is not set")
    engine = create_engine(url)
    web.Base.metadata.drop_all(engine)
    engine.dispose()
    return url


@pytest.fixture(params=["sqlite", "postgres"])
def database_url(request, database):
    """Return the address of an empty history, once for every kind of database."""
    return f"sqlite:///{database}" if request.param == "sqlite" else request.getfixturevalue("postgres_url")


@pytest.fixture
def client(database_url):
    """Return a client that sends requests to the web server without a network."""
    server = web.create_app(database_url, network=False)
    yield server.test_client()
    server.extensions["database"].dispose()


@pytest.fixture
def sqlite_client(database):
    """Return a client for a test that opens the history file itself."""
    return web.create_app(f"sqlite:///{database}", network=False).test_client()


def scan(client, raw):
    """Upload an email file. The request is built by hand, because Flask's test client leaves large files open."""
    start = b'--edge\r\nContent-Disposition: form-data; name="email"; filename="mail.eml"\r\n\r\n'
    return client.post("/api/scan", data=start + raw + b"\r\n--edge--\r\n",
                       content_type="multipart/form-data; boundary=edge")


def signal_ids(response):
    """Return the ids of the signs in a scan."""
    return {signal["id"] for signal in response.json["signals"]}


FLAGGED = make_email("Support <bad@x.com>", subject="First", reply_to="other@y.net",
                     body="Your account will be suspended. Confirm your password at http://192.0.2.10/login")


def test_scan_is_returned_listed_and_reopened(client):
    first = scan(client, FLAGGED)
    second = scan(client, make_email("Dana <dana@z.com>", subject="שלום"))
    assert first.status_code == 200
    assert first.json["score"] >= 60 and first.json["verdict"] == "Likely phishing"
    assert client.get(f"/api/scans/{first.json['id']}").json == first.json
    listed = client.get("/api/scans").json
    assert [row["id"] for row in listed] == [second.json["id"], first.json["id"]]
    assert set(listed[0]) == {"id", "created_at", "sender", "subject", "score", "verdict"}
    assert (listed[0]["sender"], listed[0]["subject"]) == ("Dana <dana@z.com>", "שלום")


def test_scan_time_is_utc(client):
    saved = datetime.datetime.fromisoformat(scan(client, FLAGGED).json["created_at"])
    assert saved.utcoffset() == datetime.timedelta(0)
    assert abs(datetime.datetime.now(datetime.UTC) - saved) < datetime.timedelta(minutes=1)


def test_history_survives_a_restart(client, database_url):
    saved = scan(client, FLAGGED).json
    restarted = web.create_app(database_url, network=False).test_client()
    assert restarted.get(f"/api/scans/{saved['id']}").json == saved


def test_only_the_newest_50_scans_are_listed(client):
    for _ in range(51):
        scan(client, b"From: a@x.com\r\n\r\nhi")
    assert [row["id"] for row in client.get("/api/scans").json] == list(range(51, 1, -1))


@pytest.mark.parametrize("upload", [None, b"", b"\x00\x01\x02" * 50])
def test_missing_or_invalid_file_is_refused(client, upload):
    response = client.post("/api/scan") if upload is None else scan(client, upload)
    assert response.status_code == 400 and response.json["error"]
    assert client.get("/api/scans").json == []


def test_too_large_file_is_refused(client):
    response = scan(client, b"From: a@x.com\r\n\r\n" + b"a" * parsing.MAX_FILE_SIZE)
    assert response.status_code == 413 and "10MB" in response.json["error"]


def test_huge_upload_is_refused_before_it_is_read(client):
    response = client.post("/api/scan", data=bytes(20_000_000), content_type="multipart/form-data; boundary=x")
    assert response.status_code == 413 and "10MB" in response.json["error"]


def test_file_of_the_largest_allowed_size_is_accepted(client):
    start = b"From: a@x.com\r\n\r\n"
    assert scan(client, start + b"a\n" * ((parsing.MAX_FILE_SIZE - len(start)) // 2)).status_code == 200


@pytest.mark.parametrize("path", ["/api/scans/1", "/api/scans/99999999999999999999", "/api/scans/x", "/nothing"])
def test_unknown_page_or_scan(client, path):
    response = client.get(path)
    assert response.status_code == 404 and response.json["error"]


def test_wrong_method_is_a_json_error(client):
    response = client.get("/api/scan")
    assert response.status_code == 405 and response.json["error"] and "POST" in response.headers["Allow"]


def test_another_email_from_a_flagged_sender(client):
    scan(client, FLAGGED)
    again = scan(client, make_email("Other name <BAD@x.com>", subject="Second"))
    assert "sender_flagged_before" in signal_ids(again)


def test_unsuspicious_sender_is_not_flagged(client):
    scan(client, make_email("good@x.com", subject="First"))
    assert scan(client, make_email("good@x.com", subject="Second")).json["score"] == 0


def test_same_file_gets_the_same_score(client):
    first, second = scan(client, FLAGGED).json, scan(client, FLAGGED).json
    assert (first["score"], first["signals"]) == (second["score"], second["signals"])


def test_message_is_saved_without_the_attachments(sqlite_client, database):
    saved = scan(sqlite_client, make_email("a@x.com", body="zebraword", attachments=[("a.txt", b"lionword")])).json
    assert saved["body"] == "zebraword" and "body" not in sqlite_client.get("/api/scans").json[0]
    assert sqlite_client.get(f"/api/scans/{saved['id']}").json["body"] == "zebraword"
    assert b"zebraword" in database.read_bytes() and b"lionword" not in database.read_bytes()


def test_same_email_is_recognized(client):
    first = scan(client, FLAGGED).json
    scan(client, make_email("dana@z.com"))
    pasted = scan_pasted(client, FLAGGED.decode())  # the same email, with other line ends
    third = scan(client, FLAGGED).json
    assert first["scanned_before"] is None
    assert pasted["scanned_before"] == {"count": 1, "score": first["score"], "verdict": first["verdict"]}
    assert third["scanned_before"]["count"] == 2 and third["score"] == first["score"]
    assert client.get(f"/api/scans/{third['id']}").json == third


@pytest.mark.parametrize("html, shown", [
    ("<p>Hello  Dana,</p><p>Your\nbill</p>", "Hello Dana,\n\nYour bill"),
    ('<a href="https://evil.example/x">bank.co.il</a> now', "bank.co.il [evil.example] now"),
    ('Hi<span style="display:none">secret</span> there', "Hi there"),
    ("<style>p {}</style><script>x()</script>a<br>b", "a\nb"),
    ("&lt;b&gt;x&lt;/b&gt;", "<b>x</b>"),
])
def test_message_is_shown_as_a_reader_sees_it(html, shown):
    assert analyze(make_email("a@x.com", html=html), network=False).body == shown


def test_message_prefers_the_html_like_mail_programs():
    raw = (b'From: a@x.com\r\nContent-Type: multipart/alternative; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nplain'
           b"\r\n--b\r\nContent-Type: text/html\r\n\r\n<b>page</b>\r\n--b--")
    assert analyze(raw, network=False).body == "page"


def test_long_or_strange_message_can_be_saved():
    body = analyze(make_email("a@x.com", body="a\u202eb\u200bc\x07 " + "word " * 10_000), network=False).body
    assert body.startswith("abc word") and body.endswith("[The rest is not shown.]") and len(body) < 21_000


def test_hostile_sender_and_subject_are_saved(client):
    raw = b"From: =?utf-8?b?AA==?= <" + b"a" * 5_000 + b"\xff@x.com>\r\nSubject: " + b"=?utf-8?b?AA==?=\xed\xa0\x80s" * 3_000
    response = scan(client, raw + b"\r\n\r\nhi")
    assert response.status_code == 200 and "Sender history" not in response.json["not_checked"]
    row = client.get("/api/scans").json[0]
    assert all(len(row[name]) < 300 and row[name].isprintable() for name in ("sender", "subject"))


def test_health(sqlite_client, database):
    assert sqlite_client.get("/health").json == sqlite_client.get("/health/database").json == {"status": "ok"}
    with sqlite3.connect(database) as connection:
        connection.execute("DROP TABLE scans")
    connection.close()
    for response in (sqlite_client.get("/health/database"), sqlite_client.get("/api/scans"), scan(sqlite_client, FLAGGED)):
        assert response.status_code == 503 and response.json["error"]
    assert sqlite_client.get("/health").status_code == 200  # a server is not replaced because the database is down


@pytest.fixture
def private(database):
    """Return a client of a server that has a login."""
    login = web.Login("team", "right", "key")
    return web.create_app(f"sqlite:///{database}", network=False, login=login).test_client()


def test_site_needs_the_password(private):
    assert private.get("/health").status_code == 200
    for path in ("/api/scans", "/api/scans/1", "/health/database", "/nothing"):
        refused = private.get(path)
        assert refused.status_code == 401 and refused.json["error"]
        assert "WWW-Authenticate" not in refused.headers  # the page asks for the password, and not the browser
    with private.get("/") as page:  # the page itself holds nothing secret, and has the login form
        assert page.status_code == 200 and 'type="password"' in page.text
    for wrong in (("team", "wrong"), ("other", "right"), ("", "")):
        assert private.get("/api/scans", auth=wrong).status_code == 401
    assert private.get("/api/scans", auth=("team", "right")).status_code == 200


@pytest.mark.parametrize("value", ["", "Basic", "Basic %%%", "Basic /////w==", "Basic dGVhbQ==", "Basic \xe9", "Bearer", "Bearer a=b",
                                   "Bearer \xe9", "Digest a=b"])
def test_malformed_login_is_refused(private, value):
    assert private.post("/api/scan", headers={"Authorization": value}).status_code == 401


def test_api_key_only_scans(private):
    key = {"Authorization": "Bearer key"}
    assert private.post("/api/scan", headers=key).status_code == 400  # allowed in, but there is no file
    for path in ("/api/scan", "/api/scans", "/api/scans/1", "/health/database"):
        assert private.get(path, headers=key).status_code == 401


def test_other_sites_cannot_use_the_login(private):
    # A browser asks first before another site may send a password, and it must not be told yes.
    headers = {"Origin": "https://evil.test", "Access-Control-Request-Method": "POST",
               "Access-Control-Request-Headers": "authorization"}
    answer = private.options("/api/scan", headers=headers)
    assert not [name for name in answer.headers.keys() if name.lower().startswith("access-control")]


def test_without_a_login_only_this_computer_is_answered(client):
    assert client.get("/api/scans").status_code == 200
    refused = client.get("/api/scans", environ_base={"REMOTE_ADDR": "10.0.0.5"})
    assert refused.status_code == 403 and refused.json["error"]
    assert client.get("/", environ_base={"REMOTE_ADDR": "10.0.0.5"}).status_code == 403
    assert client.get("/health", environ_base={"REMOTE_ADDR": "10.0.0.5"}).status_code == 200


def test_log_holds_no_text_from_the_email(client, monkeypatch, caplog):
    def fail(raw, **options):
        raise RuntimeError("secretword")

    monkeypatch.setattr(web, "analyze", fail)
    response = scan(client, FLAGGED)
    assert response.status_code == 500 and "secretword" not in response.text
    assert "RuntimeError at test_detector.py:" in caplog.text and "secretword" not in caplog.text


def test_database_can_be_chosen_by_a_setting(database, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{database}")
    scan(web.create_app(network=False).test_client(), FLAGGED)
    assert database.exists()


def test_server_starts_while_the_database_is_down():
    server = web.create_app("postgresql+psycopg://a:b@127.0.0.1:1/x", network=False).test_client()
    assert server.get("/health").status_code == 200
    for response in (server.get("/api/scans"), server.get("/health/database"), scan(server, FLAGGED)):
        assert response.status_code == 503 and response.json["error"]


def test_history_works_after_the_database_returns(postgres_url):
    server = web.create_app(postgres_url, network=False)
    engine = server.extensions["database"]

    def refuse(*args):
        raise psycopg.OperationalError("the database is down")

    event.listen(engine, "do_connect", refuse)
    assert server.test_client().get("/api/scans").status_code == 503
    event.remove(engine, "do_connect", refuse)
    assert server.test_client().get("/api/scans").status_code == 200


def test_servers_that_start_together_create_one_table(postgres_url):
    def first_answer(_):
        """Start a server and return its answer to the first request."""
        return web.create_app(postgres_url, network=False).test_client().get("/api/scans").status_code

    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(first_answer, range(8))) == [200] * 8


class FakeSecrets:
    """Secrets Manager with prepared answers. The last answer of a secret is repeated."""

    def __init__(self, **answers):
        self.answers, self.asked = answers, []

    def get_secret_value(self, SecretId):
        """Return or raise the next answer."""
        self.asked.append(SecretId)
        answers = self.answers[SecretId]
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return {"ARN": "arn", "Name": SecretId, "SecretString": json.dumps(answer)}


@pytest.fixture
def connects(monkeypatch):
    """Replace the connection to Postgres with one that accepts only the password "new"."""
    attempts = []

    def connect(**options):
        attempts.append(options)
        if options["password"] != "new":
            raise psycopg.OperationalError(f"refused {len(attempts)}")
        return "connection"

    monkeypatch.setattr(cloud.psycopg, "connect", connect)
    return attempts


def test_database_password_is_read_once(connects):
    secrets = FakeSecrets(db=[{"username": "u", "password": "new"}])
    password = cloud.DatabasePassword(secrets, "db", "host.test")
    assert (password.connect(), password.connect()) == ("connection", "connection")
    assert secrets.asked == ["db"]
    assert (connects[0]["host"], connects[0]["user"], connects[0]["sslmode"]) == ("host.test", "u", "verify-full")
    assert connects[0]["connect_timeout"] == 5 and "statement_timeout=5000" in connects[0]["options"]


def test_changed_database_password_is_read_again(connects):
    secrets = FakeSecrets(db=[{"username": "u", "password": "old"}, {"username": "u", "password": "new"}])
    password = cloud.DatabasePassword(secrets, "db", "host.test")
    assert password.connect() == "connection"
    assert [options["password"] for options in connects] == ["old", "new"]
    password.connect()
    assert len(secrets.asked) == 2


def test_database_that_is_down_is_not_tried_again(connects):
    password = cloud.DatabasePassword(FakeSecrets(db=[{"username": "u", "password": "old"}]), "db", "host.test")
    with pytest.raises(psycopg.OperationalError, match="refused 1"):
        password.connect()
    assert len(connects) == 1


def test_failed_reading_of_the_password_shows_the_database_error(connects):
    secrets = FakeSecrets(db=[{"username": "u", "password": "old"}, EndpointConnectionError(endpoint_url="x")])
    with pytest.raises(psycopg.OperationalError, match="refused 1"):
        cloud.DatabasePassword(secrets, "db", "host.test").connect()


def test_unreadable_database_password_is_a_database_error():
    secrets = FakeSecrets(db=[EndpointConnectionError(endpoint_url="x")])
    engine = cloud.connect_database(secrets, "db", "host.test")
    response = web.create_app(engine, network=False).test_client().get("/api/scans")
    assert response.status_code == 503


class FakeCache:
    """A cache in the memory, which keeps text like the real one."""

    def __init__(self, error=None):
        self.kept, self.error = {}, error

    def get(self, name):
        """Return the kept text or fail."""
        if self.error:
            raise self.error
        return self.kept.get(name, (None, None))[0]

    def set(self, name, value, ex):
        """Keep a text with its time to live or fail."""
        if self.error:
            raise self.error
        self.kept[name] = (value, ex)


def test_cache_keeps_a_date_for_a_day():
    cache, date = FakeCache(), datetime.datetime(2020, 5, 1, 12, 30, tzinfo=datetime.UTC)
    dates = cloud.DomainDates(cache)
    assert dates.get("x.com") is None
    dates.set("x.com", date)
    assert dates.get("x.com") == date and dates.get("y.com") is None
    assert [ex for _, ex in cache.kept.values()] == [86400]


@pytest.mark.parametrize("error", [redis.TimeoutError(), redis.ConnectionError(), OSError(), AttributeError()])
def test_broken_cache_is_a_miss(error):
    dates = cloud.DomainDates(FakeCache(error))
    assert dates.get("x.com") is None
    assert dates.set("x.com", datetime.datetime.now(datetime.UTC)) is None


def test_cache_connection_is_encrypted_and_short():
    pool = cloud.connect_cache("cache.test").cache.connection_pool
    assert pool.connection_class is redis.SSLConnection
    assert pool.connection_kwargs["socket_timeout"] < 1 and pool.connection_kwargs["socket_connect_timeout"] < 1


def test_dead_database_connection_is_replaced(postgres_url):
    engine = cloud.connect_database(FakeSecrets(), "db", "host.test")
    engine = create_engine(postgres_url, pool_pre_ping=engine.pool._pre_ping)
    server = web.create_app(engine, network=False).test_client()
    assert server.get("/api/scans").status_code == 200
    with psycopg.connect(postgres_url.replace("+psycopg", ""), autocommit=True) as other:
        other.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                      " WHERE datname = current_database() AND pid <> pg_backend_pid()")
    assert server.get("/api/scans").status_code == 200
    engine.dispose()


@pytest.mark.parametrize("value", ["", "nonsense", "2020-05-01"])
def test_bad_value_in_the_cache_is_a_miss(value):
    cache = FakeCache()
    dates = cloud.DomainDates(cache)
    dates.set("x.com", datetime.datetime.now(datetime.UTC))
    cache.kept = {name: (value, ex) for name, (_, ex) in cache.kept.items()}
    assert dates.get("x.com") is None


@pytest.fixture
def aws(monkeypatch):
    """Prepare the settings and the secrets of a server on AWS. Nothing is really there."""
    for name in cloud.SETTINGS:
        monkeypatch.setenv(name, "127.0.0.1")
    monkeypatch.setenv("APP_SECRET_ID", "app")
    secrets = FakeSecrets(app=[{"username": "team", "password": "right", "api_key": "key"}])
    monkeypatch.setattr(cloud, "open_secrets", lambda region: secrets)
    monkeypatch.setattr(sender, "shared_dates", None)
    return secrets


def test_cloud_app_has_a_login_and_a_shared_cache(aws):
    server = cloud.create_cloud_app().test_client()
    assert server.get("/health").status_code == 200
    assert server.get("/api/scans").status_code == 401
    assert server.get("/nothing", auth=("team", "right")).status_code == 404  # let in, and there is no such page
    assert isinstance(sender.shared_dates, cloud.DomainDates)


@pytest.mark.parametrize("missing", ["APP_SECRET_ID", "DATABASE_SECRET_ID", "DATABASE_HOST", "CACHE_HOST", "AWS_REGION"])
def test_cloud_app_does_not_start_without_its_settings(aws, monkeypatch, missing):
    monkeypatch.setenv(missing, "")
    with pytest.raises(RuntimeError, match=missing):
        cloud.create_cloud_app()


@pytest.mark.parametrize("answer", [
    EndpointConnectionError(endpoint_url="x"), {"username": "team", "password": "zebraword"}, "zebraword",
    {"username": "team", "password": "", "api_key": "zebraword"}, {"username": "team", "password": "zebraword", "api_key": ""},
])
def test_cloud_app_does_not_start_without_a_password(aws, answer):
    aws.answers["app"] = [answer]
    with pytest.raises(RuntimeError, match="APP_SECRET_ID") as error:
        cloud.create_cloud_app()
    assert "zebraword" not in str(error.value)


def test_no_database_connection_is_held_during_the_network_check(database, monkeypatch):
    server = web.create_app(f"sqlite:///{database}")
    in_use = []
    monkeypatch.setattr(sender, "domain_age_days", lambda domain: in_use.append(server.extensions["database"].pool.checkedout()))
    assert scan(server.test_client(), FLAGGED).status_code == 200
    assert in_use == [0]


def test_flagged_sender_is_found_with_an_index(sqlite_client, database):
    connection = sqlite3.connect(database)
    plan = connection.execute("EXPLAIN QUERY PLAN SELECT id FROM scans WHERE sender_address = 'a' AND score >= 60").fetchall()
    connection.close()
    assert "USING" in str(plan) and "INDEX" in str(plan)


def test_page_is_shown_and_treats_email_text_as_plain_text(client):
    with client.get("/") as response:
        assert response.status_code == 200 and 'type="file"' in response.text
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "http://", "https://"):
            assert risky not in response.text


def test_page_has_a_color_for_every_suspicious_verdict(client):
    with client.get("/") as response:
        assert verdict_for(60) in response.text and verdict_for(30) in response.text


def read_sample(name):
    """Return the bytes of a sample email."""
    return (names.DATA_DIR.parent / "samples" / f"{name}.eml").read_bytes()


def test_page_takes_a_dropped_file_and_pasted_text(client):
    with client.get("/") as response:
        page = response.text
    assert "<textarea" in page and '"pasted.txt"' in page
    assert '"dragover"' in page and '"drop"' in page
    # One button for a file and for text, and one place that checks them and sends them.
    assert page.count('id="button"') == 1 and page.count('"api/scan"') == 1 and page.count("problemOf(") == 3


def test_page_checks_the_type_and_the_size_like_the_server(client):
    with client.get("/") as response:
        assert 'accept=".eml,.txt"' in response.text and "(eml|txt)$/i" in response.text
        assert web.TOO_LARGE in response.text


def scan_pasted(client, text):
    """Send text the way the page does: as a small text file, with the line ends of a text box."""
    raw = text.replace("\r\n", "\n").encode()
    return client.post("/api/scan", data={"email": (io.BytesIO(raw), "pasted.txt")}).json


def test_pasted_source_is_checked_as_a_full_email(client):
    raw = read_sample("hebrew_bank")
    pasted, whole = scan_pasted(client, raw.decode()), analyze(raw, network=False)
    assert (pasted["score"], pasted["sender"], pasted["subject"]) == (whole.score, whole.sender, whole.subject)
    assert "Sender" not in pasted["not_checked"]


def test_pasted_text_is_checked_as_text_only(client):
    result = scan_pasted(client, "Hello Dana,\nThe meeting moved to three o'clock.")
    assert result["sender"] == "" and {"Sender", "Attachments"} <= set(result["not_checked"])


def test_evaluate_counts_what_was_caught():
    result = evaluate([read_sample("hebrew_bank"), read_sample("payment_fraud")],
                      [read_sample("newsletter"), read_sample("receipt")])
    assert result["phishing"] == {"emails": 2, "unreadable": 0, "at_30": 1.0, "at_60": 1.0}
    assert result["legit"] == {"emails": 2, "unreadable": 0, "at_30": 0.0, "at_60": 0.0}
    assert result["missed"] == {} and result["false_alarms"] == {}


def test_evaluate_counts_the_signs_in_the_mistakes():
    weak = make_email("Dana Levi <a@x.com>")
    result = evaluate([weak, weak, read_sample("receipt")], [read_sample("hebrew_bank")])
    assert result["missed"] == {"sender_name_not_in_address": 2}
    assert result["false_alarms"]["sender_impersonation"] == 1


def test_evaluate_continues_after_an_unreadable_file():
    result = evaluate([b"", read_sample("hebrew_bank")], [])
    assert result["phishing"] == {"emails": 1, "unreadable": 1, "at_30": 1.0, "at_60": 1.0}
    assert result["legit"] == {"emails": 0, "unreadable": 0, "at_30": 0.0, "at_60": 0.0}


def test_evaluate_never_uses_the_network(monkeypatch):
    monkeypatch.setattr(sender, "domain_age_days", lambda domain: pytest.fail("used the network"))
    evaluate([make_email("a@x.com")], [])


def test_emails_are_split_into_two_stable_halves():
    emails = [make_email("a@x.com", subject=str(i)) for i in range(400)]
    halves = [in_test_half(raw) for raw in emails]
    assert halves == [in_test_half(raw) for raw in emails]
    assert 140 < sum(halves) < 260


@pytest.mark.parametrize("line_end", [b"\n", b"\r\n"])
def test_mbox_file_is_split_into_emails(tmp_path, line_end):
    first = [b"From a@x.com Thu Jan  2 10:00:00 2025", b"From: a@x.com", b"", b"One", b"", b"From here on, text.", b""]
    second = [b"From b@y.com Fri Jan  3 10:00:00 2025", b"From: b@y.com", b"", b"Two", b""]
    (tmp_path / "all.mbox").write_bytes(line_end.join(first + second))
    emails = list(load_emails(tmp_path / "all.mbox"))
    assert [parse_email(raw).sender_address for raw in emails] == ["a@x.com", "b@y.com"]
    assert b"From here on" in emails[0] and b"Two" not in emails[0]


def test_folder_can_hold_single_emails_and_mbox_files(tmp_path):
    (tmp_path / "inner").mkdir()
    (tmp_path / "1.eml").write_bytes(b"From: a@x.com\n\nhi")
    (tmp_path / "inner" / "2").write_bytes(b"From b@y.com Fri Jan  3 10:00:00 2025\nFrom: b@y.com\n\nhi")
    assert [parse_email(raw).sender_address for raw in load_emails(tmp_path)] == ["a@x.com", "b@y.com"]


def test_evaluate_command_uses_only_the_chosen_half(tmp_path, capsys):
    emails = [make_email("a@x.com", subject=str(i)) for i in range(20)]
    for i, raw in enumerate(emails):
        (tmp_path / f"{i}.eml").write_bytes(raw)
    in_test = sum(in_test_half(raw) for raw in emails)
    for half, count in (("test", in_test), ("tune", 20 - in_test)):
        assert evaluate_main(["--phishing", str(tmp_path), "--legit", str(tmp_path), "--half", half]) == 0
        assert f"Phishing: {count} emails" in capsys.readouterr().out


def test_evaluate_command_refuses_a_missing_path(tmp_path):
    with pytest.raises(SystemExit) as stop:
        evaluate_main(["--phishing", str(tmp_path / "none"), "--legit", str(tmp_path), "--half", "tune"])
    assert stop.value.code == 2


def sender_name_ids(name, address="x@other.com"):
    """Return the ids of the signs of an email with this sender."""
    return {signal.id for signal in check_sender(parse_email(make_email(f'"{name}" <{address}>')))}


@pytest.mark.parametrize("name", ["Support example.org", "Example.Org", "IT desk | mail.example.co.uk", "example.org_Account"])
def test_sender_name_that_shows_another_site(name):
    assert "sender_name_has_other_address" in sender_name_ids(name)


@pytest.mark.parametrize("name, address", [
    ("Example.org", "news@mail.example.org"),  # its own site
    ("Amazon.com", "a@amazon.co.uk"),  # another site of the same organization
    ("Wei.Li", "a@x.com"), ("J. Smith", "a@x.com"), ("Levi v1.2", "a@x.com"),
])
def test_sender_name_without_another_site(name, address):
    assert "sender_name_has_other_address" not in sender_name_ids(name, address)


@pytest.mark.parametrize("header", ["To", "Cc"])
def test_replies_to_the_mailing_list_are_fine(header):
    raw = f"From: a@x.com\r\n{header}: Dana <d@z.com>, The list <List@y.org>\r\nReply-To: list@y.org\r\nList-Id: <list.y.org>\r\n\r\nhi".encode()
    assert check_sender(parse_email(raw)) == []
    # Without the mark of a mailing list, or with another address, the reply goes to a stranger.
    for changed in (raw.replace(b"List-Id", b"X-Id"), raw.replace(b"list@y.org", b"evil@y.org")):
        assert [signal.id for signal in check_sender(parse_email(changed))] == ["sender_reply_to_differs"]


@pytest.mark.parametrize("text", [
    "Action required: verify your mailbox", "Your password expires today. Keep the same password",
    "Your messages are on hold. Confirm your email address", "Final reminder: update your payment details",
    "Your access has been restricted. Restore your membership",
    "פג תוקף הסיסמה. יש לאמת את תיבת הדואר", "התשלום נדחה. נא לעדכן אמצעי תשלום",
])
def test_mailbox_and_payment_alarms(text):
    signals = check_wording(parse_email(make_email("a@x.com", body=text)))
    assert [signal.id for signal in signals] == ["wording_request_with_pressure"]


@pytest.mark.parametrize("text", [
    "I will send you an email about the update", "The meeting is on hold until Sunday",
    "This feature needs no action from you", "We moved the release to Monday",
])
def test_ordinary_text_is_not_a_request_with_pressure(text):
    signals = check_wording(parse_email(make_email("a@x.com", body=text)))
    assert "wording_request_with_pressure" not in {signal.id for signal in signals}


def hidden(style, tag="span"):
    """Return HTML in which hidden text splits the words of a phishing request."""
    piece = f'<{tag} style="{style}">zq</{tag}>'
    return "<p>" + " ".join(word[:2] + piece + word[2:] for word in "urgent please confirm your password".split()) + "</p>"


@pytest.mark.parametrize("style", ["display:none", "font-size: 0px; color:red", "FONT-SIZE:0", "visibility: hidden",
                                   "opacity:0", "font-size:0.0em"])
def test_text_hidden_inside_words(style):
    signals = check_wording(parse_email(make_email("a@x.com", html=hidden(style))))
    assert {signal.id for signal in signals} == {"wording_hidden_text", "wording_request_with_pressure"}


@pytest.mark.parametrize("html", [
    hidden("font-size:0.9em"), hidden("opacity:0.5"), hidden("color:red"),
    '<div style="display:none">Preview text</div><p>Hello</p>' * 10,  # an ordinary newsletter
    '<table><tr><td style="font-size:0">a<b>b</b>c</td></tr></table>' * 10,
])
def test_ordinary_styles_are_not_hidden_words(html):
    signals = check_wording(parse_email(make_email("a@x.com", html=html)))
    assert "wording_hidden_text" not in {signal.id for signal in signals}


def test_unclosed_hidden_text_does_not_hide_the_email():
    html = '<p style="display:none">x' + '<p>Urgent: confirm your password. <a href="http://192.0.2.1/">Go</a>'
    r = analyze(make_email("a@x.com", html=html), network=False)
    assert {"wording_request_with_pressure", "link_ip"} <= {signal.id for signal in r.signals}


def test_many_hidden_pieces_are_read_quickly():
    e = make_email("a@x.com", html=("a<b style='display:none'>x</b>" * 60_000) + "<i style='font-size:0" + "0" * 100_000 + "'>")
    start = time.perf_counter()
    analyze(e, network=False)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("url, is_free", [
    ("https://login-page.web.app/x", True), ("https://ipfs.io/ipfs/abc", True), ("https://pub-12.r2.dev/a.html", True),
    ("https://example.com/web.app", False),
])
def test_link_to_free_hosting(url, is_free):
    signals = check_links(parse_email(make_email("a@x.com", body=url)))
    assert ("link_free_hosting" in {signal.id for signal in signals}) == is_free


@pytest.mark.parametrize("name", ["OneDrive", "Share Point", "WeTransfer", "American Express", "Wells Fargo"])
def test_more_known_organizations(name):
    assert "sender_impersonation" in sender_name_ids(name)


@pytest.mark.parametrize("text, found", [
    ("Dear Customer, hello", True), ("Dear valued customer", True), ("Hi dana@x.com, hello", True),
    ("Hello user", True), ("לקוח יקר, שלום", True),
    ("Dear Dana, hello", False), ("Hi, write to dana@x.com", False), ("Our customer service is open", False),
    ("Dear customers of the past", False),
])
def test_greeting_without_a_name(text, found):
    signals = check_wording(parse_email(make_email("a@x.com", body=text)))
    assert ("wording_no_name" in {signal.id for signal in signals}) == found


def test_long_greeting_is_checked_quickly():
    e = make_email("a@x.com", body="dear " * 200_000 + "hi " + "a" * 200_000 + " hi" + " " * 200_000)
    start = time.perf_counter()
    analyze(e, network=False)
    assert time.perf_counter() - start < 5


HIDDEN = '<span style="display:none">zq</span>'


def test_one_split_word_is_still_read():
    e = parse_email(make_email("a@x.com", html=f"<p>Urgent: please con{HIDDEN}firm your password</p>"))
    assert [signal.id for signal in check_wording(e)] == ["wording_request_with_pressure"]


@pytest.mark.parametrize("before", [
    '<wbr style="display:none">', '<table><col style="display:none"></table>', '<div><p style="display:none">x</div>',
    '<div><span style="display:none">x</div>', '<p style="display:none">x<p>', '<li style="display:none">x<li>',
    '<b hidden>x</b></b></i>', '<image style="display:none">', '<keygen hidden>', '<td style="display:none">', '<tr hidden>',
    '<p style="display:none">x<ul></ul>', '<p style="display:none">x<hr>', '<p style="display:none">x<center></center>',
])
def test_one_hidden_tag_does_not_hide_the_rest(before):
    e = parse_email(make_email("a@x.com", html=before + hidden("display:none")))
    assert {"wording_hidden_text", "wording_request_with_pressure"} <= {signal.id for signal in check_wording(e)}


def test_hidden_text_inside_a_link():
    e = parse_email(make_email("a@x.com", html=f'<a href="https://evil.example/">pay{HIDDEN.replace("zq", "zq ")}pal.com</a>'))
    assert [signal.id for signal in check_links(e)] == ["link_text_mismatch"]


def test_many_open_tags_are_read_quickly():
    e = make_email("a@x.com", html="<b style='display:none'>" * 100_000 + "x" + "</i>" * 100_000 + "<p>" * 50_000)
    start = time.perf_counter()
    analyze(e, network=False)
    assert time.perf_counter() - start < 5


def test_long_mbox_line_is_read_quickly(tmp_path):
    (tmp_path / "a").write_bytes(b"From " + b"1" * 1_000_000)
    start = time.perf_counter()
    list(load_emails(tmp_path))
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("piece", [
    '<span style="display:none"><br>zq</span>', '<span style="display:none">z<span>q</span>w</span>',
    '<b><span style="display:none">zq</b>', '<span style="display:none"/>zq</span>', '<div style="display:none">zq</div>',
    '&shy;<span hidden>zq</span>', '&#8203;<span hidden>zq</span>&#8203;', '<i hidden>z<i hidden>q</i>w</i>',
])
def test_ways_to_split_a_word(piece):
    html = f'<p>Urgent: please con{piece}firm your pass{piece}word <a href="https://evil.example/">pay{piece}pal.com</a></p>'
    e = parse_email(make_email("a@x.com", html=html))
    assert [signal.id for signal in check_wording(e)] == ["wording_request_with_pressure", "wording_hidden_text"]
    assert "link_text_mismatch" in {signal.id for signal in check_links(e)}


@pytest.mark.parametrize("start, end", [
    ('<div style="font-size:0">', "</div>"), ('<p style="display:none">x<hr>', "</p>"), ("<wbr hidden>", "</wbr>"),
    ("<td hidden><tr hidden>", "</tr></td>"),
])
def test_split_words_inside_a_tag_that_looks_hidden(start, end):
    e = parse_email(make_email("a@x.com", html=start + hidden("display:none") + end))
    assert {"wording_hidden_text", "wording_request_with_pressure"} <= {signal.id for signal in check_wording(e)}


@pytest.mark.parametrize("empty", [
    "<img hidden>", '<input style="display:none">', "<meta hidden>", "<image hidden>", "<td hidden>", "<tr hidden>",
])
def test_empty_hidden_tag_does_not_hide_the_words_after_it(empty):
    split = HIDDEN + empty
    e = parse_email(make_email("a@x.com", html=f"<p>Urgent: please con{split}firm your pass{split}word, con{split}firm</p>"))
    assert [signal.id for signal in check_wording(e)] == ["wording_request_with_pressure", "wording_hidden_text"]


@pytest.mark.parametrize("wrapper", ["<wbr hidden>", '<div style="font-size:0">'])
def test_split_words_inside_many_hidden_tags(wrapper):
    e = parse_email(make_email("a@x.com", html="<div>" + wrapper * 5 + hidden("display:none") + "</div>" * 6))
    assert {"wording_hidden_text", "wording_request_with_pressure"} <= {signal.id for signal in check_wording(e)}


@pytest.mark.parametrize("text", [
    f"paypal{HIDDEN}.com", f"paypal.com{HIDDEN}", f"{HIDDEN}paypal.com", 'paypal.com<span hidden> secure</span>',
    '<span hidden>go </span>paypal.com',
])
def test_hidden_text_anywhere_in_a_link(text):
    e = parse_email(make_email("a@x.com", html=f'<a href="https://evil.example/">{text}</a>'))
    assert "link_text_mismatch" in {signal.id for signal in check_links(e)}


@pytest.mark.parametrize("split", ["{word}" + HIDDEN, HIDDEN + "{word}"])
def test_hidden_text_at_the_edge_of_words(split):
    html = " ".join(split.format(word=word) for word in "urgent please confirm your password".split())
    e = parse_email(make_email("a@x.com", html=f"<p>{html}</p>"))
    assert [signal.id for signal in check_wording(e)] == ["wording_request_with_pressure"]


@pytest.mark.parametrize("request_first", [True, False])
def test_other_split_words_do_not_cover_the_request(request_first):
    request, decoy = hidden("display:none"), "<p>" + f"some{HIDDEN}thing " * 8 + "</p>"
    inside, outside = (request, decoy) if request_first else (decoy, request)
    html = f'<div style="font-size:0"><div style="font-size:14px">{inside}</div></div>{outside}'
    e = parse_email(make_email("a@x.com", html=html))
    assert "wording_request_with_pressure" in {signal.id for signal in check_wording(e)}


@pytest.mark.parametrize("piece", ["Read more<span hidden> here</span>. ", "(<span hidden>was </span>$5) "])
def test_hidden_text_next_to_punctuation_is_ordinary(piece):
    e = parse_email(make_email("a@x.com", html=f"<p>{piece * 5}</p>"))
    assert check_wording(e) == []


def test_versions_of_a_text_do_not_form_new_phrases():
    html = "<div hidden>Preview</div><p>Account news: nothing changed this month, see you soon. To stop these, change</p>"
    assert check_wording(parse_email(make_email("a@x.com", html=html))) == []


@pytest.mark.parametrize("address, host", [
    ("www.paypa1.com/login", "www.paypa1.com"), ("paypa1.com/login", "paypa1.com"), ("(www.paypa1.com).", "www.paypa1.com"),
    ("WWW.Paypa1.com", "www.paypa1.com"), ("www.paypal.com.evil.top/login", "www.paypal.com.evil.top"),
])
@pytest.mark.parametrize("is_html", [False, True])
def test_address_without_https_is_a_link(address, host, is_html):
    text = f"Confirm your password at {address} now"
    e = parse_email(make_email("a@x.com", body=text, html=f"<p>{text}</p>" if is_html else None))
    assert {link.host for link in e.links} == {host}
    assert "link_impersonation" in {signal.id for signal in check_links(e)}
    assert "link_http" not in {signal.id for signal in check_links(e)}


@pytest.mark.parametrize("text", [
    "and/or", "see src/main.py/x", "dana@paypa1.com/x", "version 2.5/3.1", "www.", "README.nope/a",
])
def test_ordinary_text_is_not_a_link(text):
    assert parse_email(make_email("a@x.com", body=text)).links == []


@pytest.mark.parametrize("html", [
    '<img usemap="#m"><map name="m"><area href="http://192.0.2.10/l"></map>',
    '<form action="http://192.0.2.10/l"><input type="password"></form>',
    '<base href="http://192.0.2.10/"><a href="login">paypal.com</a>', '<base href="http://192.0.2.10/"><form action="/l">',
])
def test_other_kinds_of_html_links(html):
    assert "link_ip" in {signal.id for signal in check_links(parse_email(make_email("a@x.com", html=html)))}


def test_base_does_not_change_full_links():
    html = '<base href="http://[bad"><a href="https://a.example/">x</a><base href="http://192.0.2.10/"><a href="mailto:a@x.com">y</a>'
    assert {link.host for link in parse_email(make_email("a@x.com", html=html)).links} == {"a.example"}


@pytest.mark.parametrize("header", [
    "Content-Type: message/rfc822", "Content-Type: application/octet-stream; name=a.eml",
    "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=A.EML",
])
@pytest.mark.parametrize("coding", ["base64", "quoted-printable", "7bit"])
def test_attached_email_is_read(header, coding):
    inner = make_email("b@y.com", body="Urgent: confirm your password at http://192.0.2.10/l",
                       attachments=[("invoice.pdf.exe", b"MZ\x00")])
    encode = {"base64": base64.encodebytes, "quoted-printable": quopri.encodestring, "7bit": bytes}[coding]
    raw = f"From: a@x.com\r\n{header}\r\nContent-Transfer-Encoding: {coding}\r\n\r\n".encode() + encode(inner)
    found = {signal.id for signal in analyze(raw, network=False).signals}
    assert {"link_ip", "wording_request_with_pressure", "file_double_extension"} <= found


def test_many_attached_emails_inside_each_other_are_refused():
    raw = b"hi"
    for _ in range(40):
        raw = b"From: a@x.com\r\nContent-Type: application/octet-stream; name=a.eml\r\n\r\n" + raw
    with pytest.raises(InvalidEmail):
        parse_email(raw)


@pytest.mark.parametrize("change", [
    lambda raw: b"\r\n \r\n" + raw, lambda raw: b"Original message\r\n" + raw, lambda raw: b"Original message\n\n" + raw,
])
def test_text_before_the_headers_does_not_hide_the_email(change):
    raw = Path("samples/hebrew_bank.eml").read_bytes()
    assert analyze(change(raw), network=False).score == analyze(raw, network=False).score


def test_first_line_before_the_headers_is_read_too():
    e = parse_email(b"Confirm at http://192.0.2.10/l\nFrom: a@x.com\n\nhi")
    assert e.sender_address == "a@x.com" and e.links[0].host == "192.0.2.10" and "Confirm" in e.text


def test_email_without_a_sender_is_still_read():
    raw = re.sub(rb"(?m)^From:.*\n", b"", Path("samples/disguised_file.eml").read_bytes())
    r = analyze(raw, network=False)
    assert r.score >= 60 and "Sender" in r.not_checked and "Attachments" not in r.not_checked


@pytest.mark.parametrize("encoding", ["windows-1255", "utf-16", "utf-8-sig"])
def test_hebrew_text_file_in_other_encodings(encoding):
    assert "הזן סיסמה" in parse_email("שלום, הזן סיסמה".encode(encoding)).text


@pytest.mark.parametrize("url", ["https://outlook.office365.com/mail", "https://www.ebay.co.uk/x", "https://www.google.ca/"])
def test_more_official_domains(url):
    assert check_links(parse_email(make_email("a@x.com", body=url))) == []


@pytest.mark.parametrize("text", [
    "If this was you, no action needed.", "No further action required", "No action required",
])
def test_no_action_needed_is_not_pressure(text):
    assert not read_pressure(text)


def test_action_needed_is_pressure():
    assert read_pressure("Action needed") and read_pressure("No action means your account will be suspended")


def read_pressure(text):
    """Tell whether the wording check finds pressure in a text."""
    return "wording_pressure" in {signal.id for signal in check_wording(parse_email(make_email("a@x.com", body=text)))}


@pytest.mark.parametrize("coded", [b"", b"A", b"!!!!", b"=", b"\xff\xfe: x\n\n=ZZ", "שלום".encode(), b"From: x\n\nQQ"])
@pytest.mark.parametrize("coding", [b"base64", b"quoted-printable", b"x-unknown"])
def test_broken_attached_email_does_not_crash(coded, coding):
    raw = b"From: a@x.com\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: " + coding + b"\r\n\r\n" + coded
    assert parse_email(raw).sender_address == "a@x.com"


@pytest.mark.parametrize("text", ["a." * 1_000_000, "a-" * 1_000_000, "www." * 500_000, "a.co/" * 400_000, "a b.co/x " * 200_000,
                                  "\n" * 2_000_000 + "x", "x" * 2_000_000 + "\nFrom"])
def test_addresses_in_long_text_are_found_quickly(text):
    start = time.perf_counter()
    parse_email(text.encode())
    assert time.perf_counter() - start < 8


@pytest.mark.parametrize("charset", ["charset=undefined", "charset=idna", "charset=punycode", "charset*=utf-8''%00"])
@pytest.mark.parametrize("coding", ["base64", "quoted-printable"])
def test_strange_charset_in_an_attached_email_does_not_crash(charset, coding):
    raw = (f"From: a@x.com\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: {coding}\r\n\r\n"
           f"Content-Type: text/plain; {charset}\r\n\r\n").encode() + b"\xff"
    assert parse_email(raw).sender_address == "a@x.com"


@pytest.mark.parametrize("text, host", [
    ("היכנסו ל-paypal.com/activity", "paypal.com"), ("ראו ב-google.com/maps", "google.com"), ("לleumi.co.il/contact", "leumi.co.il"),
])
def test_hebrew_prefix_is_not_part_of_an_address(text, host):
    e = parse_email(make_email("a@x.com", body=text))
    assert [link.host for link in e.links] == [host] and check_links(e) == []


def test_hebrew_prefix_does_not_hide_a_sign():
    ids = {signal.id for signal in check_links(parse_email(make_email("a@x.com", body="ב-bit.ly/abc וגם ב-www.paypa1.com")))}
    assert {"link_shortener", "link_impersonation"} <= ids


@pytest.mark.parametrize("address", ["paypa1.com/", "paypa1.com:8080/login"])
def test_more_addresses_without_https(address):
    assert [link.host for link in parse_email(make_email("a@x.com", body=f"Go to {address} now")).links] == ["paypa1.com"]


def test_attached_emails_are_not_read_many_times_quickly():
    block = (b"Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n"
             b"Content-Type: application/x; name=a.eml\n\n")
    start = time.perf_counter()
    try:
        analyze(b"From: a@x.com\n" + block * 5 + b"hello there " * 100_000, network=False)
    except InvalidEmail:
        pass
    assert time.perf_counter() - start < 4


@pytest.mark.parametrize("before", [b"\r\n", b"\xef\xbb\xbf", b"Original message\r\n"])
def test_attached_email_with_text_before_its_headers(before):
    inner = before + base64_email("Confirm at http://192.0.2.10/l")
    raw = make_email("a@x.com", attachments=[("a.eml", inner)])
    assert "192.0.2.10" in {link.host for link in parse_email(raw).links}


def base64_email(text):
    """Build an email whose text is coded, so that it is found only if the headers are read."""
    return b"From: b@y.com\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(text.encode())


@pytest.mark.parametrize("extra", [b"\xff", b"\xe9"])
def test_one_damaged_letter_does_not_hide_hebrew_text(extra):
    r = analyze("דחוף: הזן סיסמה תוך 24 שעות ".encode() + extra, network=False)
    assert "wording_request_with_pressure" in {signal.id for signal in r.signals}


def test_text_that_starts_like_a_header_is_not_lost():
    e = parse_email(b"Received: your refund\nLink: http://192.0.2.10/login")
    assert "refund" in e.text and e.links
