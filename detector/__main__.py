"""Command line: python -m detector FILE [--offline]"""
import argparse
import sys
from pathlib import Path

from detector import Result, analyze
from detector.headers import InvalidEmail, clean_spaces

MAX_SHOWN_LENGTH = 200


def printable(text: str) -> str:
    """Remove characters that could control the terminal or change the order of the text."""
    return "".join(letter if letter.isprintable() else " " for letter in text)


def short(text: str) -> str:
    """Shorten a text from the email, so that it cannot fill the screen and look like part of the summary."""
    text = clean_spaces(printable(text))
    return text if len(text) <= MAX_SHOWN_LENGTH else text[:MAX_SHOWN_LENGTH] + "..."


def summary(result: Result) -> str:
    """Write the result as text."""
    lines = [f"Sender:  {short(result.sender)}", f"Subject: {short(result.subject)}", "",
             f"Score:   {result.score}/100", f"Verdict: {result.verdict}"]
    if result.not_checked:
        lines.append(f"Not checked: {', '.join(result.not_checked)}")
    if result.attack:
        lines.append(f"Attack:  {result.attack}")
    if result.signals:
        lines += ["", "Reasons:"] + [f"  +{signal.points:<3} {signal.reason}" for signal in result.signals]
    lines += ["", f"What to do: {result.advice}"]
    return "\n".join(printable(line) for line in lines)


def main(argv: list[str]) -> int:
    """Check one email file and print the summary. Return 0, or 2 if the file cannot be read."""
    parser = argparse.ArgumentParser(prog="python -m detector", description="Check an email file for phishing.")
    parser.add_argument("file", help="an email saved as .eml or .txt")
    parser.add_argument("--offline", action="store_true", help="do not look up the age of the sender's domain")
    options = parser.parse_args(argv)
    try:
        result = analyze(Path(options.file).read_bytes(), network=not options.offline)
    except (OSError, InvalidEmail) as error:
        print(f"The email was not analyzed: {printable(str(error))}", file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # so that Hebrew can always be printed
    print(summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
