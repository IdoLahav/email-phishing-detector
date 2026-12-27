# Phishing email detector

Give it an email and it answers three questions: how suspicious is it, why, and what should you do about it.

The detector is a set of Python rules with no AI and no paid services. It runs as a command-line script, as a web page,
and inside Gmail as an add-on. The web version runs on AWS, on two EC2 instances behind an Application Load Balancer, and
everything there is built with Terraform.

![The web page, showing a scan of one of the sample emails](docs/screenshots/site.png)

**Contents:** [Quick start](#quick-start) · [How it decides](#how-it-decides) · [How accurate it is](#how-accurate-it-is) ·
[AWS architecture](#aws-architecture) · [Deploy and destroy](#deploy-and-destroy) · [Monitoring](#monitoring) ·
[What happens when something breaks](#what-happens-when-something-breaks) · [Gmail add-on](#gmail-add-on) ·
[Known limits](#known-limits) · [Repository layout](#repository-layout)

## Quick start

You need Python 3.12. On Windows:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m detector samples\hebrew_bank.eml   # scan one file and print a summary
.venv\Scripts\python app.py                                # or open the web page at http://127.0.0.1:5000
```

On Linux and macOS, use `.venv/bin/python` and forward slashes.

It reads `.eml` and `.txt` files. `samples/` has six emails to try. To scan one of your own from Gmail, open it and choose
**More > Download message**, or use **Show original** and paste the text into the page. Only one check goes online, the age
of the sender's domain, and `--offline` turns it off.

Run the tests with `.venv\Scripts\python -m pytest`. They never touch the internet.

## How it decides

Every suspicious sign is worth a fixed number of points. The points add up to a score out of 100:

| Score | Verdict |
|---|---|
| 0-29 | No significant suspicion found |
| 30-59 | Suspicious, worth checking |
| 60-100 | Likely phishing |

It never says that an email is safe, because all it can know is that it found nothing. If a check could not run, the result
says which one.

| It looks at | For example | Code |
|---|---|---|
| Links | The text shows one site but the link opens another, an IP address instead of a name, look-alike domains, shorteners | `detector/links.py` |
| Sender | A company's name on someone else's address, failed DMARC, replies that go to another domain, a domain less than 30 days old | `detector/sender.py` |
| Wording | Requests for passwords or money, threats and urgency, text hidden inside words. English and Hebrew | `detector/wording.py` |
| Attachments | Programs disguised as documents, scripts, Office macros, password-protected ZIP files | `detector/attachments.py` |
| History | A sender whose earlier email was likely phishing. An email that was already scanned is also recognized | `app.py` |

All the points are in one table in `detector/scoring.py`. A weak sign is worth 5 to 10, so it takes several of them to reach
a warning, while a misleading link is worth 35 and is enough on its own. The same kind of sign counts once even if ten links
have it. Passing DMARC earns nothing back, since an attacker can pass it with a domain of their own.

I chose rules over a trained model because I wanted to be able to explain every single point. It also makes the detector
free, fast and usable offline. The price is that an attacker with fresh wording has a better chance of getting through.

The email itself is treated as hostile. Links are never opened, attachments are never unpacked or run, and the page shows
the message as plain text, with the real destination written next to each link.

## How accurate it is

I measured it on public collections of real emails. Half of them were used while improving the rules, and the other half
was measured once, at the end:

| Final half | Emails | Flagged (30+) | Likely phishing (60+) |
|---|---|---|---|
| Phishing, 2022-2025 | 795 | **71.2%** | 30.1% |
| Legitimate, 2002-2003 | 2,133 | **2.0%** | 0.3% |

The first version caught 41% with 9% false alarms on the improvement half. Going through its mistakes one by one brought
that to 78% and 3%.

These numbers are probably kinder than real life:

- The legitimate emails are 20 years older than the phishing, and many come from technical mailing lists. Modern newsletters
  and account notices would cause more than 2% false alarms.
- All the phishing was sent to one person, and a quarter of it shows that person's own domain in the sender's name. Without
  that sign, the improvement half drops from 78% to 70%.
- Emails from the same campaign can land in both halves.
- I found no Hebrew collection to measure on, and the domain age check was off.
- I made small fixes after the final measurement and did not repeat it. On the improvement half they moved each result by
  less than half a point.

The phishing comes from the [Nazario corpus](https://monkey.org/~jose/phishing/) by Jose Nazario (2022 to 2025, CC BY 4.0),
and the legitimate mail from the [SpamAssassin corpus](https://spamassassin.apache.org/old/publiccorpus/) (`easy_ham`,
`easy_ham_2` and `hard_ham` of 20030228, without the files named `cmds`). To repeat the measurement, put them in `datasets/`,
which Git ignores, and be careful, because these are real malicious emails:

```powershell
.venv\Scripts\python evaluate.py --phishing datasets\phishing --legit datasets\legit --half test
```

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
    cw -. email .-> owner([Owner])
```

**Availability.** The two servers sit in different availability zones. The load balancer checks each one every 10 seconds
and stops sending requests to a server that fails. Auto Scaling then replaces it. RDS keeps a standby copy in the other zone
and switches to it by itself.

**Security.** Only the load balancer and API Gateway can be reached from the internet. The servers, the database and the
cache are in private subnets, and each accepts connections only from the layer in front of it. Data is encrypted on disk, and
in transit everywhere except between the load balancer and the servers. The page and the history need a password. The add-on
has a key of its own, which can scan but cannot read the history.

**Permissions.** There are no AWS keys on the servers. Their IAM role can read the application package and two secrets, write
logs and metrics, and accept a Session Manager connection, which replaces SSH.

**Reliability.** The whole environment can be deleted and built again from code. A new version starts new servers next to the
old ones, and the old ones leave only after the new ones have been healthy for 10 minutes.

### Why there are two addresses

The application is exposed through the load balancer, as `balancer_url`. A browser shows a warning there, because a trusted
certificate requires a domain and the project has none, so Terraform signs a certificate itself.

`site_url` solves this. It is an API Gateway address, which comes with a trusted certificate for free, and it passes every
request on to the same load balancer. Google's servers also refuse self-signed certificates, so the Gmail add-on needs it too.
With a domain I would put a certificate from ACM on the load balancer and drop API Gateway.

### Performance

ElastiCache keeps the age of each domain for 24 hours and shares it between the servers. In a test on 19 real domains, the
median scan went from 0.59 to 0.39 seconds. It also keeps the site from being blocked by the public registries, which
refuse many questions in a row. If the cache is down, scans still work and only this check gets slower.

The group is fixed at two servers. To handle more traffic, raise `max_size` and add a scaling policy on CPU.

### Cost

About $0.19 an hour, or $4.50 a day, in Stockholm (`eu-north-1`) in December 2026. The NAT Gateway ($0.051), the servers
($0.043), RDS ($0.040), the load balancer ($0.034) and ElastiCache ($0.016) are most of it. While working on the project I
deleted `infra/app` every evening, which leaves about $1.40 a day. A budget sends an email when usage passes $20 in a month.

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

The split is there for the demo. `infra/base` has the parts that are slow to create (the network, RDS, ElastiCache and the
secrets), so it is built in advance. `infra/app` has the load balancer, the servers, API Gateway and the monitoring, and is
built live.

AWS sends an email that asks to confirm the alerts. The username and password are in Secrets Manager, under
`phishing-detector-login`.

A few things I learned along the way:

- Run `aws login` again before building. With a login from 12 hours earlier, everything worked except the HTTPS listener,
  which failed with "Access denied to certificate".
- In a new AWS account, the first `apply` of `infra/app` can fail while AWS is still creating the Auto Scaling role. Running
  it again is enough.
- The servers read the password once, when they start. After changing it in Secrets Manager, replace them with an instance
  refresh.
- After a code change, `apply` finishes before the servers do. Replacing them takes about 12 minutes, and this shows when it
  is `Successful`. If the new code never becomes healthy, the old servers stay.

  ```powershell
  aws autoscaling describe-instance-refreshes --auto-scaling-group-name phishing-detector --profile phishing-detector --region eu-north-1 --query "InstanceRefreshes[0].Status"
  ```

The Terraform state stays on the computer that ran it and is not in Git, because it holds the certificate's private key. For
a team I would keep it in S3, encrypted and with locking.

To delete everything, start with `app`, since it is built on top of `base`. The last command lists what is left, though
deleted resources can stay on the list for a while:

```powershell
terraform -chdir=infra/app destroy
terraform -chdir=infra/base destroy
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=phishing-detector --profile phishing-detector --region eu-north-1
```

This also deletes the history and the secrets, with no final backup. In production I would turn on deletion protection.

## Monitoring

Everything is on one CloudWatch dashboard, `phishing-detector`:

| Question | Where to look |
|---|---|
| Are the servers healthy? | Healthy and unhealthy servers, as the load balancer sees them |
| How busy are they? | CPU, memory and disk of each server |
| How many requests reach the load balancer? | Requests per minute |
| Do they succeed? | Responses by type (2xx, 4xx, 5xx) and response time |
| Where are the logs? | Links to three log groups (requests, application, server installation) and the latest errors |

![The dashboard while a new version was released](docs/screenshots/dashboard.png)

In this picture a new version was released at 12:56. Two new servers joined the old pair, and at 13:06 the old ones left.

Five alarms send an email: a missing server, application errors, no answer from the servers, high CPU, and a database that is
running out of space. The request log has the time, address, status and duration of each request. Passwords, keys and the
content of emails are never logged.

## What happens when something breaks

I tested this on the running system on 26 December 2026, with a steady flow of requests:

| Test | Result |
|---|---|
| Terminated a server | 8 of 191 requests failed, all within 20 seconds. A replacement was working after 3 minutes, and the alarm arrived at about the same time |
| Forced the database to switch to its standby | Scans and history were unavailable for 16 seconds. The page stayed up and no scan was lost |
| Released new code, twice | None of 1,428 requests failed |

![The first two tests on the dashboard](docs/screenshots/failures.png)

## Gmail add-on

The add-on scans the open email from a side panel, with the same detector and the same history.

![The add-on's panel in Gmail](docs/screenshots/gmail.png)

This is a test email that I sent to myself. The program that sent it passed the link through Google, which is why
google.com appears there.

The add-on is a small Apps Script project in `gmail-addon/`. It can read only the email that is open, and only after a click.
It sends the original message, headers included, to the same `/api/scan` that the page uses. The key is kept in the project's
Script Properties and is not in the code.

To install it:

1. Deploy the site and get its address with `terraform -chdir=infra/app output site_url`.
2. Create a project in [Apps Script](https://script.google.com/home/projects/create) and turn on **Project Settings > Show
   "appsscript.json" manifest file in editor**.
3. Copy `Code.gs` and `appsscript.json` into it.
4. Under **Project Settings > Script Properties**, set `SITE` to the address and `API_KEY` to the `api_key` value from the
   `phishing-detector-login` secret.
5. Choose **Deploy > Test deployments > Install** and refresh Gmail.

The address changes whenever `infra/app` is rebuilt, and the key whenever `infra/base` is, so step 4 has to be repeated. The
tests run without Google, on Node 20 or newer: `node --test gmail-addon/test.js`.

## Known limits

**Detection**

- Wording in languages other than English and Hebrew is not recognized. QR codes, text inside images and links inside PDFs
  are not read.
- Real password-reset and sign-in notices are often marked "worth checking", because they read just like the attacks that
  imitate them. A sender's name such as "Wix.com" is also marked when the company writes from another domain.
- An attack from a hijacked account, or through a real service such as PayPal, shows few signs.
- Services such as Microsoft Safe Links rewrite links, which can hide where a link leads or look like a mismatch.
- In a forwarded email the content is checked, but the original sender is not.
- Some registries, such as those of `.io` and `.il`, did not return the age of a domain. The result then lists "Domain age" as
  not checked.
- Text hidden with a `<style>` block is not recognized as hidden.
- An email that is built to be slow can take 15 to 40 seconds. API Gateway and the add-on stop waiting after about 25, but the
  server finishes the scan and saves it in the history.

**Deployment**

- Everyone shares one password and sees one history, which includes the text of scanned emails (up to 20,000 characters, never
  the attachments). Separate users would need something like Cognito.
- There is a single NAT Gateway. If its zone fails, the other server keeps working, but without domain ages, and new servers
  cannot be installed. A second one costs about $0.05 an hour.
- New servers download their Python packages when they start, so they depend on PyPI. A prebuilt machine image would fix that.
- The application connects to Postgres as the main user. One with fewer permissions would be safer.
- API Gateway checks the name on the load balancer's certificate, but not who signed it.
- API Gateway is limited to 10 requests a second for all visitors together. There is no limit per visitor, or on requests that
  go straight to the load balancer. AWS WAF would add one.

**Add-on**

- An email of almost exactly 10MB is refused, because that is API Gateway's limit for a whole request.
- Google passes emails on as text, so Hebrew in an old encoding such as windows-1255 can arrive damaged.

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
