# Phishing Link Checker

A Chrome / Edge extension (Manifest V3) that warns you **before** you open a phishing link or type
your password on a look-alike page. Every check runs inside your browser — nothing is sent anywhere.

![Warning before opening a look-alike link](docs/dialog.webp)

## What it does

* **Hover a link** → a small warning appears if the link looks risky.
* **Click a dangerous link** → it stops and asks: *Go back (recommended)* or *Open anyway*.
* **A page asks for your password but imitates a brand** (e.g. `paypa1.com`) → a red banner tells you not to type it.
* **Toolbar button** → the verdict for the current page, a box to check any pasted link, an on/off switch and your trusted sites.

![Banner on a look-alike login page](docs/login.webp)

## What it looks for

| Signal | Example |
|---|---|
| Look-alike brand names (letter swaps, extra words) | `paypa1.com`, `arnazon.in`, `hdfcbank-kyc.in`, `paypalsecure.com` |
| A brand used as a subdomain of another site | `paypal.com.account-verify.top` |
| Link text that shows one site but opens another | text `www.onlinesbi.sbi` → opens `evil-site.example` |
| Letters from another alphabet (punycode) | `xn--pypal-4ve.com` |
| The `@` trick, bare IP addresses | `https://google.com@evil.example`, `http://192.168.10.5/login` |
| `javascript:` / `data:` links | |
| Softer signals: throw-away endings (`.xyz`, `.top`…), "login / verify / KYC" in the site name, short links, sign-in pages without HTTPS | |

Brands covered include Google, Microsoft, Apple, Amazon, PayPal, Facebook, Instagram, WhatsApp, Netflix,
LinkedIn, GitHub, Flipkart, Paytm, PhonePe, SBI, HDFC Bank, ICICI Bank, Axis Bank, Kotak, IRCTC and the
Income Tax portal (`src/checker.js`, easy to extend).

**Honest limits:** these are rules, not a blocklist. A brand-new phishing site with an unrelated name
(`best-offers-today.com`) will not be caught, and a real site can occasionally get a "careful" warning.
The domain logic knows the common Indian and UK suffixes (`.co.in`, `.gov.in`, `.co.uk`…), not the full
Public Suffix List.

## Install (developer mode)

1. Download or clone this repository.
2. Open `chrome://extensions` (or `edge://extensions`) and turn on **Developer mode**.
3. Click **Load unpacked** and choose this folder.

## Privacy

* Permissions: `storage` (your settings and trusted sites) and `activeTab` (the popup reads the current tab's address when you open it).
* The content script reads link addresses on the pages you visit to check them locally.
* No analytics, no servers, no remote code — `npm run check` fails the build if a network call or remote script is added.

## Development

```bash
npm test        # 10 tests of the rules (Node's built-in test runner, no dependencies)
npm run check   # manifest + "no network calls" check
npm run zip     # package for the Chrome Web Store
```

Also tested by hand in Chrome with the extension loaded: dangerous link stopped, safe link opens
normally, look-alike login page gets the banner.

MIT licensed. Made by [Hari Hara Sudhan](https://trhariharasudhanportfolio.vercel.app/).
