# Phishing Email Triage Tool

A rule-based Python tool that checks an email for phishing signs, gives a verdict
and writes a ticket explaining why.

## Features

- Reads SPF, DKIM and DMARC results from email headers
- Finds Reply-To and Return-Path mismatches
- Flags suspicious links, lure wording and risky attachments
- Scores each email: 0-2 Safe, 3-5 Suspicious, 6+ Malicious
- Optional VirusTotal and AbuseIPDB lookups (not tested, not used in results)

## How to run

**Requirements:** Linux (tested on Kali), Python 3, Git and wget. No Python packages to install.

**1. Clone the repository**

```bash
git clone https://github.com/<your-username>/phishing-triage-tool.git
cd phishing-triage-tool
```

**2. Download the sample emails** (about 1.2 GB transfer)

```bash
python3 download_samples.py
```

If the legitimate emails fail to download, run `python3 get_legit.py`.

**3. Check one email**

```bash
python3 triage.py samples/dev/phishing/phishing_001.eml
```

The ticket is printed and saved in `reports/`.

**4. Measure the tool**

```bash
python3 evaluate.py dev     # 100 emails
python3 evaluate.py test    # 400 emails
```

**5. Optional online lookups**

```bash
cp .env.example .env        # then add your API keys
python3 triage.py samples/dev/phishing/phishing_001.eml --lookup
```

## Results

400 test emails (200 phishing, 200 legitimate):

| Measure | Before tuning | After tuning |
|---|---|---|
| Detection rate | 23.5% | 52.5% |
| False positive rate | 23.5% | 5.0% |
| Precision | 50.0% | 91.3% |
| Accuracy | 50.0% | 73.8% |

Rules were built on a separate set of 100 emails.

## Project files

| File | Purpose |
|---|---|
| `triage.py` | Checks one email and writes a ticket |
| `evaluate.py` | Measures results on many emails |
| `download_samples.py` | Downloads the sample emails |
| `get_legit.py` | Retries the legitimate email download |

## Data

- [Phishing Pot](https://github.com/rf-peixoto/phishing_pot): phishing samples
- [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/): legitimate emails

## Limitations

- Misses almost half of phishing emails in testing
- Word lists are English only
- Mailing-list headers can be faked to skip some checks
- Legitimate samples are from 2002-2003

## Safety

The phishing samples are real. Do not open attachments or visit links.

## Note

The base code was built with AI assistance.
