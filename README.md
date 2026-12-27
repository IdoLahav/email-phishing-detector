# Phishing email detector

Scans an email, scores it from 0 to 100, and explains what looks suspicious and what to do about it.

It works as a command-line script, a web page and a Gmail add-on. The web version runs on AWS, on two EC2 instances behind
an Application Load Balancer, and the whole environment is built with Terraform.

![The web page, showing a scan of one of the sample emails](docs/screenshots/site.png)

## Quick start

You need Python 3.12. On Windows:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m detector samples\hebrew_bank.eml   # scan one file and print a summary
.venv\Scripts\python app.py                                # or open the web page at http://127.0.0.1:5000
.venv\Scripts\python -m pytest                             # run the tests
```

On Linux and macOS, use `.venv/bin/python` and forward slashes. The detector reads `.eml` and `.txt` files, and `samples/`
has six to try. To scan your own email from Gmail, use **More > Download message**, or **Show original** and paste the text.

## How it decides

Every suspicious sign adds a fixed number of points, and the total sets the verdict:

| Score | Verdict |
|---|---|
| 0-29 | No significant suspicion found |
| 30-59 | Suspicious, worth checking |
| 60-100 | Likely phishing |

| Indicator | Examples | Code |
|---|---|---|
| Links | The text shows one site but the link opens another, an IP address instead of a name, look-alike domains | `detector/links.py` |
| Sender | A company's name on someone else's address, failed DMARC, a domain less than 30 days old | `detector/sender.py` |
| Wording | Requests for passwords or money, threats, urgency. English and Hebrew | `detector/wording.py` |
| Attachments | Programs disguised as documents, scripts, Office macros, password-protected ZIP files | `detector/attachments.py` |
| History | An earlier email from the same sender was likely phishing | `app.py` |

The points are all in `detector/scoring.py`. Weak signs are worth 5 to 10 and strong ones, such as a misleading link, are
worth 35.

The detector is rule-based. Every result comes with its reasons, and a scan costs nothing and needs no outside service. Only
the age of the sender's domain is looked up online, and `--offline` turns that off.

Emails are treated as hostile input. Links are never opened, attachments are never run, and the page shows the message as
plain text with the real destination next to each link.

### Accuracy

Measured once on emails that were kept aside while the rules were written:

| | Emails | Flagged (30+) |
|---|---|---|
| Phishing, 2022-2025 ([Nazario](https://monkey.org/~jose/phishing/), CC BY 4.0) | 795 | 71.2% |
| Legitimate, 2002-2003 ([SpamAssassin](https://spamassassin.apache.org/old/publiccorpus/)) | 2,133 | 2.0% |

The legitimate emails are old, so expect more false alarms on modern newsletters and account notices. All the phishing was
sent to one person, and there was no Hebrew collection to measure. `evaluate.py` repeats the measurement.

## AWS architecture

```mermaid
flowchart TB
    user([Browser]) -- "HTTPS, password" --> gw[API Gateway<br>trusted certificate]
    gmail([Gmail add-on]) -- "HTTPS, key" --> gw
    gw --> lb[Application Load Balancer<br>public subnets]
    subgraph vpc [VPC, two availability zones]
        lb --> s1[EC2 t3.small<br>zone A, private subnet]
        lb --> s2[EC2 t3.small<br>zone B, private subnet]
        s1 & s2 --> db[(RDS Postgres<br>standby in the other zone)]
        s1 & s2 --> cache[(ElastiCache<br>domain ages)]
        s1 & s2 -- "outbound only" --> nat[NAT Gateway]
    end
    s1 & s2 -. "logs and metrics" .-> cw[CloudWatch<br>dashboard and alarms]
    cw -. "alarm emails" .-> owner([Owner])
```

**Availability.** The servers are in two availability zones. The load balancer sends requests only to healthy ones, and Auto
Scaling replaces a server that fails. RDS has a standby in the other zone and switches to it by itself. In a test with one
request a second, terminating a server failed 8 of 191 requests, all within 20 seconds, and a replacement was working after 3
minutes.

**Security.** Only API Gateway and the load balancer can be reached from the internet. The servers, the database and the
cache are in private subnets, and each accepts connections only from the layer in front of it. Data is encrypted on disk.
Scans and history need a password, and the add-on has its own key, which can scan but cannot read the history.

**Permissions.** There are no AWS keys on the servers. Their IAM role can read the application package and two secrets, write
logs and metrics, and accept a Session Manager connection, which replaces SSH.

**Reliability.** The environment can be deleted and built again from code. During a release, new servers join before the old
ones leave, and in two test releases none of 1,428 requests failed.

**Performance.** ElastiCache keeps the age of each domain for 24 hours. In a test on 19 domains, this cut the median scan from
0.59 to 0.39 seconds.

**Two addresses.** The load balancer has its own public address, but without a domain its certificate is self-signed and
browsers show a warning. API Gateway provides an address with a trusted certificate and passes every request to the same load
balancer.

Everything together costs about $0.19 an hour in Stockholm (`eu-north-1`), and a budget sends an email at $20 a month.

## Deploy and destroy

You need Terraform 1.11 or newer and AWS CLI 2, with a profile called `phishing-detector`.

```powershell
aws login --profile phishing-detector
Copy-Item infra\base\terraform.tfvars.example infra\base\terraform.tfvars   # then write your email address in it
terraform -chdir=infra/base init
terraform -chdir=infra/base apply     # about 14 minutes
terraform -chdir=infra/app init
terraform -chdir=infra/app apply      # about 5 minutes, prints the address of the site
```

`infra/base` has the parts that are slow to create, such as RDS and ElastiCache, and is built in advance. `infra/app` has the
load balancer, the servers, API Gateway and the monitoring, and is built during the demo. The username and password are in
Secrets Manager, under `phishing-detector-login`.

- Run `aws login` right before building. With an old login, the HTTPS listener fails with "Access denied to certificate".
- In a new AWS account the first `apply` of `infra/app` can fail while AWS creates the Auto Scaling role. Run it again.
- The servers read the password when they start, so replace them after changing it.

To delete everything, and then list what is left (deleted resources can stay on the list for a while):

```powershell
terraform -chdir=infra/app destroy
terraform -chdir=infra/base destroy
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=phishing-detector --profile phishing-detector --region eu-north-1
```

## Monitoring

One CloudWatch dashboard, `phishing-detector`, shows:

- healthy and unhealthy servers, as the load balancer sees them
- CPU, memory and disk of each server
- requests per minute, how many succeed or fail, and response times
- the database and the cache
- links to the logs, and the latest application errors

![The dashboard while a new version was released](docs/screenshots/dashboard.png)

Here a new version was released at 12:56. Two new servers joined, and at 13:06 the old ones left.

Five alarms cover a missing server, application errors, no answer from the servers, high CPU and low database storage. They
are also sent by email. Passwords, keys and the content of emails are never logged.

## Gmail add-on

Scans the open email from a side panel, with the same detector and the same history.

![The add-on's panel in Gmail](docs/screenshots/gmail.png)

This is a test email. Its link went through Google's redirect service, so the panel shows google.com.

It is a small Apps Script project in `gmail-addon/`. It can read only the email that is open, and only after a click. To
install it:

1. Get the address of the site with `terraform -chdir=infra/app output site_url`.
2. Create a project in [Apps Script](https://script.google.com/home/projects/create) and turn on **Project Settings > Show
   "appsscript.json" manifest file in editor**.
3. Copy `Code.gs` and `appsscript.json` into it.
4. Under **Project Settings > Script Properties**, set `SITE` to the address and `API_KEY` to the `api_key` value from the
   `phishing-detector-login` secret.
5. Choose **Deploy > Test deployments > Install** and refresh Gmail.

Its tests run on Node 20 or newer: `node --test gmail-addon/test.js`.

## Limits and next steps

This is a demo environment, kept small on purpose. For production I would change the following:

| Today | In production |
|---|---|
| One shared password and one history, which includes the text of scanned emails | Personal accounts with Cognito, a separate history for each user, and automatic deletion of old emails |
| A self-signed certificate on the load balancer, with API Gateway in front | A domain with an ACM certificate on the load balancer, and no need for API Gateway |
| A limit of 10 requests a second for everybody together | AWS WAF, with a limit for each visitor |
| Plain HTTP between the load balancer and the servers, inside the private network | HTTPS all the way |
| Always two servers | Auto Scaling by load |
| One NAT Gateway. If its zone fails, new servers cannot be installed | One in each zone |
| Servers download their packages when they start | A prebuilt machine image |
| The application uses the main database user | A user with only the permissions it needs |
| Terraform state on one computer | State in S3, encrypted and locked |
| Everything is deleted with the environment | Deletion protection and a final backup |

The detector has limits of its own. It does not read QR codes, text inside images or links inside PDF files, and it knows
wording only in English and Hebrew. Real password-reset and sign-in notices are often marked "worth checking". Attacks sent
from a hijacked account show few signs. Some registries do not publish the age of a domain, and the result then says that it
was not checked. A next step would be to add reputation data for links and senders.

## Repository layout

```
detector/          the detector, one file per check
app.py             the web server and the history
cloud.py           the AWS side of the server: secrets, Postgres and the cache
index.html         the web page
data/              known organizations and their real domains
samples/           six example emails, written for this project
evaluate.py        the accuracy measurement
test_detector.py   the tests
gmail-addon/       the Gmail add-on and its tests
infra/base/        Terraform for the parts that are built in advance
infra/app/         Terraform for the parts that are built in the demo
docs/screenshots/  the pictures in this file
```
