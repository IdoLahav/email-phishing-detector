# Phishing email detector

Reads an email file, gives it a score from 0 to 100, and explains every point: what looks suspicious, which known attack
it fits, and what to do. It runs as a script or as a small web page with a history of scans.

| Score | Verdict |
|---|---|
| 0-29 | No significant suspicion found |
| 30-59 | Suspicious, worth checking |
| 60-100 | Likely phishing |

The tool never says that an email is safe. It can only say that it found nothing.

## Run it

Python 3.12 is needed. On Windows:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m detector samples\hebrew_bank.eml
.venv\Scripts\python app.py
```

The third line checks one file and prints a summary. The last one starts the web page at http://127.0.0.1:5000.
On Linux and macOS use `.venv/bin/python` and `/` in paths.

The script accepts `.eml` and `.txt` files. In Gmail: open an email, then **More > Download message**. Add `--offline` to
skip the only check that uses the internet, the age of the sender's domain.

Run the tests, which never use the internet:

```powershell
.venv\Scripts\python -m pytest
```

## What it checks

| Indicator | Examples of signs | Code |
|---|---|---|
| Suspicious links | The text shows one site and the link opens another; a number instead of a site name; look-alike names; shorteners; free hosting | `detector/links.py` |
| Spoofed sender | The name mentions a company or a site, but the address is elsewhere; failed DMARC; replies go to another domain; a domain under 30 days old | `detector/sender.py` |
| Suspicious wording | Asks for a password or money; urgency and threats; no personal greeting; hidden text inside words. English and Hebrew | `detector/wording.py` |
| Attachments | A program disguised as a document; script files; Office macros; HTML pages; ZIP files with a password | `detector/attachments.py` |
| History of actions | Every scan is saved; a sender that was found to be likely phishing before gets more points | `app.py` |

## How the score works

Each sign has a fixed number of points, all in one table: `POINTS` in `detector/scoring.py`. The score is their sum, up
to 100.

- Each kind of sign counts once, even if ten links have it.
- One deception counts once, even if it appears in both the sender and a link.
- A weak sign gives 5 to 10 points, so it never decides alone. A strong one, such as a misleading link, gives 35.
- Passing a check such as DMARC does not lower the score, because attackers can pass it with a domain of their own.

## How well it works

Measured on public collections of real emails. They were split in two by a fixed rule: one half was used to improve the
detector, and the other was measured once, after the work was finished.

| Final half | Emails | Marked 30+ | Marked 60+ |
|---|---|---|---|
| Phishing, 2022-2025 | 795 | **71.2%** | 30.1% |
| Legitimate, 2002-2003 | 2,133 | **2.0%** (false alarms) | 0.3% |

On the improvement half, the first version caught 41% with 9% false alarms. Reading its mistakes led to general changes,
which brought it to 78% and 3%: more account and payment warnings, sites shown in the sender's name, free hosting, hidden
text, and no more points for ordinary mailing lists.

**Read these numbers with care:**

- The two groups differ in more than phishing. The legitimate emails are 20 years older, and many are from technical
  mailing lists, so false alarms on modern newsletters and account notices are probably more common than 2%.
- All the phishing was sent to one person. A quarter of it shows that person's own domain in the sender's name. Without
  that one sign, the improvement half would have reached 70% instead of 78%.
- A review after the final measurement led to small fixes, mainly for hidden text and for links that were not read. The final half was not
  measured again. On the improvement half they changed each result by less than half a point.
- Similar emails from one campaign can fall in both halves, which makes the result look a little better.
- The internet check was off, and there was no Hebrew collection to measure.

To repeat the measurement, download the emails into `datasets/` (it is not in Git) and run:

```powershell
.venv\Scripts\python evaluate.py --phishing datasets\phishing --legit datasets\legit --half test
```

- Phishing: [Nazario phishing corpus](https://monkey.org/~jose/phishing/) by Jose Nazario, files 2022 to 2025, CC BY 4.0.
- Legitimate: [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/), `easy_ham`, `easy_ham_2`
  and `hard_ham` from 20030228. Leave out the files named `cmds`, which are not emails.

These are real malicious emails. Do not open their links or attachments.

## Design decisions

- **Rules, not AI.** Every point can be explained, it runs offline, and it costs nothing. The price is that new wording
  can slip through.
- **General signs, not lists of known attacks.** Most signs work for companies that the tool has never heard of.
- **A false alarm is better than a missed attack.** 30 points are enough for "worth checking".
- **The email is treated as hostile.** Links are never opened and attachments are never run or unpacked. The headers are
  read with our own code, because damaged ones can crash or mislead Python's reader. The page shows email text only as
  plain text.
- **Privacy.** The body and the attachments are never saved or logged; a reason can quote a few words. Only the name of
  the sender's domain leaves the computer, for the age check.
- **Flask and SQLite.** The server is small, and SQLite needs no installation. `DATABASE_URL` selects another database.

## Limits

- Wording that avoids the known phrases, or is in a language other than English and Hebrew, is found only by other signs.
- Real password-reset, sign-in and expiry notices are often marked "worth checking", because they are worded like attacks.
- A sender's name that contains a site, such as "Wix.com", is marked when the company writes from another domain.
- Text hidden through a `<style>` block is not recognized as hidden, only text hidden by its own tag. Deliberately broken
  HTML can also confuse this check, because it does not read a page exactly like a browser.
- An attacker can add the headers of a mailing list, so that a reply address on another domain gives no points.
- Mail security services such as Microsoft Safe Links rewrite links. The tool sees only the service's address, so it can
  report a mismatch that is not real, or miss where the link really leads.
- In a forwarded email, the text, links and files are checked, but not its original sender.
- QR codes, text inside images, and links inside PDF files are not read.
- An attack sent from a real account that was broken into, or through a real service such as PayPal, shows few signs.
- The page has no login. Run it only on your own computer until one is added.
- Ordinary emails take a small part of a second, and 10MB of plain text takes 1 to 3 seconds. A 10MB email that is built
  to be slow, with many levels of hidden text or more than 100,000 links, can take 15 to 40 seconds and 1GB of memory.

## Files

```
detector/          the detector, one file for each check
app.py             the web server and the history
index.html         the page
evaluate.py        the measurement
test_detector.py   the tests
data/              known organizations and their real domains
samples/           six example emails, written for this project
docs/              the design and the work plan
```
