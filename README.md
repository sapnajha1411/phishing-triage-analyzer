# phishing-triage-analyzer
A Python SOC-style triage tool that reads .eml email files and scores them for phishing indicators, including SPF/DKIM/DMARC results, urgency wording, lookalike domains and suspicious links. Built to demonstrate how automated alerts are tuned, how false positives are reduced, and why a final verdict still needs a human analyst.
# phishing-triage-analyzer

A Python tool that reads `.eml` email files and scores them for phishing indicators. It checks authentication results, urgency wording, lookalike sender domains and suspicious links, then gives a LOW, MEDIUM or HIGH risk verdict.

## What it does

- Reads a raw `.eml` email file
- Checks SPF, DKIM and DMARC results from the headers
- Flags sender and Reply-To domain mismatches
- Detects lookalike domains (fuzzy matching against trusted domains)
- Looks for urgency wording such as "24 hours" or "verify now"
- Checks links in the body against trusted domains, counting each domain once
- Prints a score, a verdict and the reasons behind it

## How to run

```
python analyzer.py sample_suspicious.eml
```

Requires Python 3. No extra libraries needed.

## Sample output

```
File: sample_suspicious.eml
Score: 12 -> HIGH RISK
  - From (example-company.com) aur Reply-To (gmail.com) alag hain
  - Authentication fail: spf=fail
  - Urgency word: '24 hours'
  - Suspicious link domain: example-company-test.net
```

## Bugs found and fixed

1. **Subdomain false positive:** A legitimate job-board email was flagged HIGH RISK because its subdomain was not in the trusted list. Fixed by matching subdomains of trusted domains (`is_trusted`).
2. **Duplicate link counting:** The same tracking domain was counted once for every link, inflating the score. Fixed by counting each domain only once (`seen_domains`).

## What this teaches

- Common phishing red flags: generic greetings, artificial urgency, signup links and vague offers
- What SPF, DKIM and DMARC check, and why passing them does not make the content safe
- Parsing `.eml` files and extracting links with Python
- How automated alerts are tuned and why false positives happen
- Why a final verdict needs a human analyst to verify

## Limitations

- The tool only looks at patterns and domains. It does not understand meaning or context.
- The trusted domain list is hand-written and must be maintained.
- Tracking domains used by bulk email senders can look suspicious even when the email is legitimate.
- A LOW score does not prove an email is safe, and a HIGH score does not prove it is malicious.

## Status

Learning project, built as part of SOC analyst practice.
