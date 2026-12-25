"""Measure the detector on real emails: how much phishing it catches and how many false alarms it gives."""
import argparse
import hashlib
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from detector import Result, analyze
from detector.headers import InvalidEmail
from detector.scoring import PHISHING_SCORE, SUSPICIOUS_SCORE

# An mbox file holds many emails. Each one starts after an empty line, with a line such as
# "From a@x.com Thu Jan  2 10:00:00 2025".
MBOX_START = re.compile(rb"(?:\A|(?<=\n\n)|(?<=\n\r\n))From (?=[^\r\n]*\d{4})[^\r\n]*\r?\n")


def load_emails(path: Path) -> Iterator[bytes]:
    """Read every email in a file or in a folder. A file can hold one email, or many in the mbox format."""
    files = sorted(file for file in path.rglob("*") if file.is_file()) if path.is_dir() else [path]
    for file in files:
        data = file.read_bytes()
        if data.startswith(b"From "):
            yield from MBOX_START.split(data)[1:]  # nothing comes before the first start line
        else:
            yield data


def in_test_half(raw: bytes) -> bool:
    """Tell whether an email is kept for the final test. The same email always gets the same answer."""
    return hashlib.sha256(raw).digest()[0] % 2 == 0


def analyze_all(emails: Iterable[bytes]) -> tuple[list[Result], int]:
    """Return the results, and how many files could not be read as emails."""
    results, unreadable = [], 0
    for raw in emails:
        try:
            results.append(analyze(raw, network=False))
        except InvalidEmail:
            unreadable += 1
    return results, unreadable


def summarize(results: list[Result], unreadable: int) -> dict:
    """Return the number of emails, and the share that reached each score."""
    def share(score):
        """Return the part of the emails that reached a score."""
        return sum(result.score >= score for result in results) / len(results) if results else 0.0

    return {"emails": len(results), "unreadable": unreadable,
            "at_30": share(SUSPICIOUS_SCORE), "at_60": share(PHISHING_SCORE)}


def count_signs(results: Iterable[Result]) -> dict[str, int]:
    """Count in how many emails each sign appears, the most common first."""
    return dict(Counter(signal.id for result in results for signal in result.signals).most_common())


def evaluate(phishing: Iterable[bytes], legit: Iterable[bytes]) -> dict:
    """Run the detector on emails whose true kind is known, and describe its mistakes."""
    caught, unreadable_phishing = analyze_all(phishing)
    passed, unreadable_legit = analyze_all(legit)
    return {"phishing": summarize(caught, unreadable_phishing),
            "legit": summarize(passed, unreadable_legit),
            "missed": count_signs(result for result in caught if result.score < SUSPICIOUS_SCORE),
            "false_alarms": count_signs(result for result in passed if result.score >= SUSPICIOUS_SCORE)}


def report(result: dict) -> str:
    """Write the measurement as text."""
    lines = []
    for title, group in (("Phishing", result["phishing"]), ("Legitimate", result["legit"])):
        lines += [f"{title}: {group['emails']} emails, {group['unreadable']} unreadable files",
                  f"  marked suspicious or worse (30+): {group['at_30']:.1%}",
                  f"  marked likely phishing (60+):     {group['at_60']:.1%}"]
    for title, signs in (("missed phishing", result["missed"]), ("false alarms", result["false_alarms"])):
        lines += ["", f"Signs found in the {title}:"]
        lines += [f"  {count:>5}  {sign}" for sign, count in signs.items()] or ["  none"]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    """Measure one half of the emails and print the report."""
    parser = argparse.ArgumentParser(description="Measure the detector on real emails.")
    parser.add_argument("--phishing", type=Path, required=True, help="a folder of phishing emails, or an mbox file")
    parser.add_argument("--legit", type=Path, required=True, help="a folder of legitimate emails, or an mbox file")
    parser.add_argument("--half", choices=["tune", "test"], required=True,
                        help="tune: for improving the detector; test: only for the final result")
    options = parser.parse_args(argv)
    for path in (options.phishing, options.legit):
        if not path.exists():
            parser.error(f"{path} does not exist")
    wanted = options.half == "test"
    phishing, legit = ((raw for raw in load_emails(path) if in_test_half(raw) == wanted)
                       for path in (options.phishing, options.legit))
    print(report(evaluate(phishing, legit)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
