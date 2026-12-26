# Phishing email detector

Reads an email file, gives it a score from 0 to 100, and explains every point: what looks suspicious, which known attack
it fits, and what to do. It runs as a script or as a small web page with a history of scans.

This file has three parts: [the detector](#run-it), [the deployment on AWS](#on-aws) with Terraform, and
[the Gmail add-on](#gmail-add-on).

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
- Reviews after the final measurement led to small fixes, mainly for hidden text and for links that were not read. The
  final half was not measured again. On the improvement half they changed each result by less than half a point.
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
- **Flask and SQLite.** The server is small, and SQLite needs no installation. On AWS the history is in Postgres.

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
- The age of a domain is unknown when its registry does not publish it, as with `.io`, or refuses many questions in a row.
  The result then says "Domain age" was not checked.
- QR codes, text inside images, and links inside PDF files are not read.
- An attack sent from a real account that was broken into, or through a real service such as PayPal, shows few signs.
- `python app.py` has no login, so it answers only on your own computer. The version on AWS asks for a password.
- Ordinary emails take a small part of a second, and 10MB of plain text takes 1 to 3 seconds. A 10MB email that is built
  to be slow, with many levels of hidden text or more than 100,000 links, can take 15 to 40 seconds and 1GB of memory.

## On AWS

![The site on AWS](docs/screenshots/site.png)

```mermaid
flowchart TB
    user([User]) -- "HTTPS, password" --> lb[Application Load Balancer<br>public subnets]
    subgraph vpc [VPC, two data centers]
        lb --> s1[EC2 t3.small<br>data center A, private]
        lb --> s2[EC2 t3.small<br>data center B, private]
        s1 & s2 --> db[(RDS Postgres<br>with a copy in the other data center)]
        s1 & s2 --> cache[(ElastiCache<br>age of domains)]
        s1 & s2 -- "way out only" --> nat[NAT Gateway]
    end
    gmail([Gmail add-on]) -- "HTTPS, key" --> gw[API Gateway<br>only scans] --> lb
    s1 & s2 -. "logs and metrics" .-> cw[CloudWatch<br>dashboard and alarms]
    cw -. email .-> owner([Owner])
```

| Requirement | How it is met |
|---|---|
| Availability | Two servers in two data centers. The load balancer sends requests only to healthy ones, and Auto Scaling replaces a server that fails. The database has a copy that takes over by itself |
| Security | Only the load balancer, and the gateway of the Gmail add-on in front of it, can be reached from the internet. Each part accepts connections only from the part before it. The disks, the database, the cache and the traffic between the user, the load balancer, the database and the cache are encrypted |
| Permissions | The servers have no AWS keys. Their role can read the app's file and its two secrets, write its logs and metrics, and accept a Session Manager connection. There is no SSH |
| Reliability | All of it is code, so it can be deleted and built again. New code starts new servers first, and removes the old ones only when the new ones answer |

### Build it

Terraform 1.11 or newer and AWS CLI 2 with `aws login` are needed. The profile is called `phishing-detector`.

```powershell
aws login --profile phishing-detector
Copy-Item infra\base\terraform.tfvars.example infra\base\terraform.tfvars   # then write your email address in it
terraform -chdir=infra/base init
terraform -chdir=infra/base apply     # about 14 minutes
terraform -chdir=infra/app init
terraform -chdir=infra/app apply      # about 5 minutes, prints the address of the site
```

Click the link in the email from AWS, or no alarm will arrive. The username and the password of the site are in Secrets
Manager, in the secret `phishing-detector-login`.

There are two folders because the database takes 13 minutes to build and the cache takes 11:

- `infra/base` is built before the demo: the network, RDS, ElastiCache, the secrets, the alert email and the budget.
- `infra/app` is built during the demo: the load balancer, the servers, the NAT Gateway, the permissions, the monitoring
  and the entrance of the Gmail add-on.

Good to know:

- **The browser shows a warning.** The site uses the free address of the load balancer, and only the owner of a domain can
  get a trusted certificate. So Terraform signs one itself. The traffic is encrypted, but the browser cannot tell who runs
  the site. With a domain, only the certificate and the address in `infra/app` would change.
- Log in again before every build. With a login that was 12 hours old, only the HTTPS listener failed, with
  "Access denied to certificate".
- In a new AWS account the first `apply` of `infra/app` can fail once, because AWS is still creating the role of Auto
  Scaling. Run it again.
- Read the plan before you approve it. When Amazon publishes a new image of Linux, the plan also replaces the servers.
- After a change of code, `apply` ends before the change does. The servers are replaced during the next 12 minutes.
  If the new code never answers, the old servers stay, so check that it ended with `Successful`, and otherwise apply the
  old code again:

  ```powershell
  aws autoscaling describe-instance-refreshes --auto-scaling-group-name phishing-detector --profile phishing-detector --region eu-north-1 --query "InstanceRefreshes[0].Status"
  ```

- The Terraform state is only on the computer that built it, and Git ignores it, because it holds the private key of the
  certificate. The passwords are not in it. A team would keep it encrypted in S3, with a lock.

### Delete it

In this order, because `app` is built on `base`:

```powershell
terraform -chdir=infra/app destroy
terraform -chdir=infra/base destroy
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=phishing-detector --profile phishing-detector --region eu-north-1
```

The last line lists what is left. Things that were deleted can stay in this list for a while.

All of it is really deleted, including the history and the secrets. A real system would keep a last backup and protect the
database from deletion.

### Monitoring

One CloudWatch dashboard, `phishing-detector`, in the order of the questions:

| Question | Where to look |
|---|---|
| Are the servers healthy? | Healthy and unhealthy servers, as the load balancer sees them |
| How much CPU and other resources do they use? | CPU, memory and disk of each server |
| How many requests arrive? | Requests per minute at the load balancer |
| Do they succeed or fail? | Answers by type (2xx, 4xx, 5xx) and the time to answer |
| Where are the logs? | Links to three log groups, and the newest errors of the app |

![The charts of the dashboard](docs/screenshots/dashboard.png)

These are the charts of the dashboard with real data. At 12:56 new code was released: two new servers joined, and at
13:06 the old ones left. The last row is the database and the cache. Five alarms send an email: a missing server, errors
of the app, no answer from the servers, busy CPUs, and a database that is almost full. The first one also sends an email
right after a build, until both servers are counted.

The access log holds the time, address, result and duration of each request. Passwords, keys and the text of emails are
never written to a log.

### What happens when something fails

All three were tested on the running system, on 26 December 2026:

| Test | Result |
|---|---|
| A server was terminated, at 1 request per second | 8 of 191 requests failed, all in the first 20 seconds. The replacement was working after 3 minutes, without any action. The alarm arrived after 3 minutes |
| The database was forced to move to its copy, at 5 requests per second | Scans and the history answered "try again" for 16 seconds. The page itself never failed. No scan was lost |
| New code was released twice, at 1 request per second | 1,428 requests, none failed. Each time took 12 minutes |

![The two tests on the dashboard](docs/screenshots/failures.png)

If the cache fails, the site works and only the age check is slower. The NAT Gateway is a single one: if its data center
fails, the server in the other one keeps answering without the age check, but no new server can be installed until it is
back. A second one costs about $0.05 per hour.

### Performance

- ElastiCache remembers the age of a domain for 24 hours, for both servers. In 19 real domains the median time of a scan
  fell from 0.59 to 0.39 seconds, including the way from Israel to Stockholm. It also protects the site from the public
  registry, which refuses many questions in a row.
- The slowest email we could build, 10MB, takes 27 seconds on a `t3.small`. The load balancer waits up to 75.
- The number of servers is fixed at two. For more traffic, raise `max_size` and add a scaling rule by CPU.

### Cost

About $0.19 per hour, or $4.50 per day, when everything is running, at the prices of Stockholm (`eu-north-1`) in December
2026. NAT Gateway $0.051, two servers $0.043, RDS $0.040, load balancer $0.034, ElastiCache $0.016. `infra/base` alone is
about $1.40 per day, so `infra/app` was deleted at the end of every working day. A budget sends an email when the use
passes $20 in a month, before credits.

### Known limits of the deployment

- A new server installs its libraries from the internet, so it cannot start while PyPI is down. A real system would prepare
  a machine image in advance, with every library at a fixed version.
- One password for everybody. Personal users would need a service such as Cognito.
- The app uses the main user of the database. A user with fewer permissions would be better.
- The traffic between the load balancer and the servers is not encrypted. It stays inside the private network.
- Nothing limits how many requests one visitor of the site can send. AWS WAF does it, for an extra price. The entrance of
  the Gmail add-on has a limit.

## Gmail add-on

Open an email in Gmail, open the panel of the add-on and click **Check this email**. The panel shows the score, the
reasons, what to do and what was not checked.

![The panel of the add-on](docs/screenshots/gmail.png)

This is a test email in Hebrew that we sent to ourselves. The link says google.com because the program that sent it passed
the link through Google. The add-on was tested on 26 December 2026 on real newsletters in Hebrew, on an email with an
attachment, and with a wrong address of the site.

It is a small Google Apps Script project in `gmail-addon/`. It sends the original email, with all its headers, to the same
`POST /api/scan` that the page uses. It is installed only for its owner, as a test deployment, and is not in Google's store.

### Install it

1. Build the site on AWS. `terraform -chdir=infra/app output gmail_url` prints the address for the add-on.
2. Sign in to Google, create a project in [Apps Script](https://script.google.com/home/projects/create), and turn on
   **Project Settings > Show "appsscript.json" manifest file in editor**.
3. Copy `Code.gs` and `appsscript.json` from `gmail-addon/` into the project, and save.
4. In **Project Settings > Script Properties** add `SITE`, the address from step 1, and `API_KEY`, the value of `api_key` in
   the secret `phishing-detector-login`.
5. Choose **Deploy > Test deployments > Install**, refresh Gmail, open an email and click the add-on's icon. Google asks for
   permission the first time.

The address changes every time `infra/app` is built again, and the key when `infra/base` is, so step 4 is then repeated.

Test it without Google, with Node 20 or newer: `node --test gmail-addon/test.js`.

### How it reaches the site

Google's servers refuse a certificate that we signed ourselves. API Gateway has a free address with a trusted certificate, so
it stands between Google and the load balancer. It passes on only `POST /api/scan`, at 2 requests per second on average, and
the app still asks for the key. The other options were to turn off the check of the certificate in the add-on, which would let
someone in the middle read the email and the key, or to buy a domain.

### Security

- **The narrowest permission.** The add-on can read only the email that is open, and only after a click.
- **The key is not in the code or in Git.** It can only scan: it cannot open the page or the history.
- **The text of the email is hostile.** The panel shows it as plain text, and errors never include it.

### Limits of the add-on

- API Gateway encrypts the way to the load balancer and checks the name in the certificate, but not who signed it. AWS says
  that this raises the risk of someone in the middle. Both ends are inside AWS, so the risk here is small. With a domain it
  would disappear.
- API Gateway accepts 10MB for a whole request, so an email of almost exactly 10MB is refused.
- Google hands over the email as text and not as bytes. Emails in UTF-8 arrive unchanged, but Hebrew in an old 8-bit encoding
  such as windows-1255 may be damaged on the way, so its wording may not be recognized. The site does not have this problem.
- The add-on stops waiting after 25 seconds, because Google stops an add-on after 30. The server still finishes the scan and
  saves it in the history. Only emails that are built to be slow need more.
- The sender and the subject of every email that is checked are kept in the history of the site, for everybody who has its
  password.

## Files

```
detector/          the detector, one file for each check
app.py             the web server and the history
cloud.py           connects the web server to AWS: secrets, Postgres and the cache
index.html         the page
evaluate.py        the measurement
test_detector.py   the tests
data/              known organizations and their real domains
samples/           six example emails, written for this project
gmail-addon/       the Gmail add-on: its code, its settings and its tests
infra/base/        Terraform: what is built ahead
infra/app/         Terraform: what is built in the demo
docs/screenshots/  pictures of the running system
```
