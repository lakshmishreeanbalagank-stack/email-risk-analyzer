# Email Risk Analyzer

A small Python program (standard library only) that scores emails for phishing risk, labels them **Low / Medium / High**, and lists the reasons for each score.

```bash
python analyzer.py emails.csv          # results table + reasons
python analyzer.py emails.csv --json   # JSON output
python -m unittest -v                  # tests
```

## Files
- `analyzer.py` - the rules, scoring and CLI
- `emails.csv` - 10 invented sample emails (5 safe, 5 suspicious) with an `expected` label
- `test_analyzer.py` - unit tests, including the submission checklist

All sample emails are fictional. Domains use `.example` (reserved, never real), `192.0.2.45` is a documentation-only IP, and names, order numbers and codes are made up. No real personal data.

## Rules and points

| Check | How it is detected | Points |
|---|---|---|
| Urgent words | "immediately", "urgent", "account suspended", "final notice", "within 24 hours", "act now", ... | 15 each, max 30 |
| Sensitive info | password, OTP / one-time code, PIN/CVV, card or bank details, "verify your account" | 25 per category, max 50 |
| Generic greeting | "Dear customer/user/client" | 5 |
| Shortened link | host is bit.ly, tinyurl.com, t.co, ... | 20 |
| Raw IP link | host is an IPv4 address | 30 |
| Brand look-alike link | see below | 30 |
| Punycode domain | host contains `xn--` | 20 |
| Non-HTTPS link | `http://` | 5 |
| Risky attachment | .exe .scr .zip .js .html .docm ... | 25 |
| Double extension | e.g. `invoice.pdf.exe` | 15 |
| Other attachment | any other file | 5 |
| Sender look-alike | sender domain imitates a brand (same test as links) | 30 |
| Display-name spoof | name says "PayPal" but domain is not paypal.com | 25 |

**Links** are extracted with the regex `(?:https?://|www\.)[^\s<>"'\)\]]+`, then trailing punctuation is stripped.

**Brand look-alikes** are caught four ways: (1) character swaps such as `1`->`l`, `0`->`o`, `rn`->`m` (`paypa1.com`); (2) one typo away from a brand (edit distance 1); (3) the brand name as a hyphenated word (`paypal-secure.com`); (4) the real domain buried in a longer host (`paypal.com.evil.example`). The genuine domain (`paypal.com`, `www.amazon.com`) is never flagged.

**Labels:** score 0-24 = Low, 25-49 = Medium, 50+ = High. A High label is only given if at least two separate reasons fired; otherwise it is capped at Medium.

## Results

| # | Email | Expected | Got | Score | Match |
|---|---|---|---|---|---|
| 1 | Team meeting moved | Low | Low | 0 | yes |
| 2 | Developer newsletter (python.org, github.com links) | Low | Low | 0 | yes |
| 3 | Amazon shipping notice (real amazon.com link) | Low | Low | 0 | yes |
| 4 | Q3 report with PDF attached | Low | Low | 5 | yes |
| 5 | Bank one-time code (OTP) message | Low | **Medium** | 25 | **false alarm** |
| 6 | PayPal look-alike (`paypa1.com`) | High | High | 150 | yes |
| 7 | "Confirm bank details" with raw IP link | High | High | 90 | yes |
| 8 | Failed delivery with `bit.ly` link | High | **Medium** | 40 | **under-called** |
| 9 | Overdue invoice, `invoice.pdf.exe` | High | High | 75 | yes |
| 10 | CEO gift-card request, no links | High | **Low** | 0 | **miss** |

7 of 10 labels matched my expectation. Every High label lists at least 2 reasons, and 4 of the 5 safe emails stayed Low, so not everything is flagged.

## One false alarm and one miss

**False alarm - email 5 (a genuine bank OTP message, labelled Medium).** The email says "Do not share your OTP with anyone". The rule only checks that the word "OTP" appears, so it cannot tell a *warning about* OTPs from a *request for* one. Medium is a mild result (nothing else was suspicious, so it did not reach High), but a real user would still get an unnecessary warning. A fix would be to look for request wording ("enter", "send", "reply with") near the keyword and to ignore sentences containing "do not share".

**Miss - email 10 (CEO gift-card scam, labelled Low).** This is a business-email-compromise scam. It has no link, no attachment, no sensitive-info keyword and no urgent word, so none of the rules fired. The danger is in the *request itself* (buy gift cards, send codes, keep it secret), which keyword and link checks cannot see. Adding rules for "gift card" and "keep this between us" would catch this exact email, but would be tuned to the example. Real detection needs sender-reputation or context checks (does the CEO normally email you this way?).

Email 8 (the `bit.ly` delivery scam) was also under-called as Medium, because a shortened link plus one urgent word only reaches 40 points. I left the thresholds alone rather than tune them to my own samples.

## Limitations
Keyword and pattern rules only: easy to evade with rewording, images of text or unusual phrasing. The brand list is small, and the "registered domain" logic is a simplification (no full public-suffix list). It scores text, not email headers (SPF/DKIM), so it is a learning tool, not a replacement for a real mail filter.
