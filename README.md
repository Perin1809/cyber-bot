# 🛡️ Cyber Security Daily Brief — WhatsApp Bot

A Python 3.11+ bot that collects the last 24 hours of cybersecurity news, active threats, CISA alerts, CISA Known Exploited Vulnerabilities (KEV), and NVD high/critical CVEs (CVSS >= 7.0), summarizes them with **Google Gemini**, and sends a clean daily brief to your WhatsApp every day at **7:30 AM IST (`Asia/Kolkata`)**.

---

## ✨ Features

- **8 Authoritative Sources**:
  - The Hacker News, BleepingComputer, Krebs on Security, Dark Reading, SecurityWeek, CISA Alerts (via `feedparser`)
  - CISA Known Exploited Vulnerabilities (KEV) JSON catalog
  - NVD REST API 2.0 (CVEs with CVSS score `>= 7.0`)
- **Strict 24-Hour Window & Deduplication**:
  - Filters strictly to the last 24 hours.
  - Merges duplicate stories across multiple outlets.
  - Tracks sent URLs in a local SQLite database (`data/sent_items.db`) so nothing is repeated.
- **Grounded AI Summaries**:
  - Uses the `google-genai` SDK (`gemini-4-hydrogen`) with JSON schema structured output.
  - Validates that returned links and CVE IDs match the collected source items so facts are never fabricated.
- **WhatsApp-Friendly Formatting & Splitting**:
  - Uses `*bold*`, `_italics_`, and emojis.
  - Automatically splits messages longer than `4096` characters cleanly at paragraph/item boundaries.
- **Resilient & Swappable**:
  - Retries failed HTTP/API requests with exponential backoff and skips failing feeds without crashing.
  - Logs to both console and rotating log files (`logs/cyber_bot.log`).
  - Twilio sending code is isolated in `sender.py` so you can easily swap providers later.

---

## 📁 Project Structure

```text
Cyber_bot/
├── .github/workflows/daily_brief.yml  # GitHub Actions daily cron (0 2 * * * UTC = 7:30 AM IST)
├── collectors/
│   ├── __init__.py
│   ├── cisa_kev.py                    # CISA Known Exploited Vulnerabilities collector
│   ├── nvd.py                         # NVD API 2.0 collector (CVSS >= 7.0)
│   └── rss.py                         # RSS collector (THN, BleepingComputer, Krebs, Dark Reading, SecurityWeek, CISA)
├── tests/
│   └── test_bot.py                    # Automated unit & pipeline tests
├── db.py                              # SQLite sent-links store
├── formatter.py                       # WhatsApp message formatter & 4096-char splitter
├── main.py                            # CLI & APScheduler entrypoint
├── models.py                          # Shared dataclasses & Pydantic digest schema
├── sender.py                          # Isolated Twilio WhatsApp sender
├── summarizer.py                      # Google Gemini API summarizer
├── utils.py                           # Logging, HTTP retries, HTML cleanup, deduplication
├── .env.example                       # Environment variables template
├── requirements.txt
└── README.md
```

---

## 1️⃣ Get a Google Gemini API Key

1. Open [Google AI Studio](https://aistudio.google.com/apikey).
2. Sign in with your Google account and click **Create API key**.
3. Copy the key and save it for your `.env` file (`GEMINI_API_KEY=...`).

---

## 2️⃣ Join the Twilio WhatsApp Sandbox (Testing)

1. Create or log into your account at [Twilio Console](https://console.twilio.com/).
2. In the left sidebar, go to **Messaging → Try it out → Send a WhatsApp message**.
3. Follow the sandbox instructions shown on screen:
   - Save the Twilio Sandbox number (usually `+1 415 523 8886`) in your phone contacts.
   - Send the unique join code shown in your console (for example, `join happy-tiger`) to that number on WhatsApp.
   - You will receive a confirmation reply from Twilio. *(Note: Sandbox sessions expire after 72 hours of inactivity; simply re-send your join code when testing later.)*
4. From the Twilio Console home page (**Account Info**), copy:
   - **Account SID** → `TWILIO_ACCOUNT_SID`
   - **Auth Token** → `TWILIO_AUTH_TOKEN`
5. Set `TWILIO_WHATSAPP_FROM=whatsapp:+14155238886` and `WHATSAPP_TO=whatsapp:+91<your-10-digit-number>`.

> **Tip:** Twilio's sandbox has a 1600-character limit on some trial endpoints. If you see a length error from Twilio Sandbox, set `MAX_MESSAGE_CHARS=1550` in `.env` so the bot splits longer briefs automatically; for standard WhatsApp Cloud / production Twilio, keep `MAX_MESSAGE_CHARS=4096`.

---

## 🔄 Alternative: Free Open-Source Senders (Baileys, Evolution API, or WAHA)

`sender.py` supports `WHATSAPP_PROVIDER=baileys`, `WHATSAPP_PROVIDER=evolution`, and `WHATSAPP_PROVIDER=waha` in addition to `twilio`.

### Option 1: Built-in Node.js Baileys Bridge (No Docker Needed)
1. Install Node dependencies once:
   ```bash
   cd wa_bridge
   npm install
   cd ..
   ```
2. Set `WHATSAPP_PROVIDER=baileys` and `WHATSAPP_TO=whatsapp:+91XXXXXXXXXX` in `.env`.
3. Link your WhatsApp once via QR code:
   ```bash
   node wa_bridge/send.mjs --auth
   ```
   Scan the QR code in WhatsApp (**Linked Devices → Link a Device**).
4. Test sending immediately:
   ```bash
   python main.py --test
   ```

### Evolution API
1. Start Evolution API (via Docker or Node.js) and scan the WhatsApp QR code once for your instance.
2. In `.env`, set:
   ```env
   WHATSAPP_PROVIDER=evolution
   EVOLUTION_BASE_URL=http://localhost:8080
   EVOLUTION_API_KEY=your_evolution_api_key
   EVOLUTION_INSTANCE=cyber-bot
   WHATSAPP_TO=whatsapp:+91XXXXXXXXXX
   ```

### WAHA (WhatsApp HTTP API)
1. Run WAHA (`docker run -d -p 3000:3000 devlikeapro/waha`) and scan the QR code in the WAHA dashboard.
2. In `.env`, set:
   ```env
   WHATSAPP_PROVIDER=waha
   WAHA_BASE_URL=http://localhost:3000
   WAHA_API_KEY=
   WAHA_SESSION=default
   WHATSAPP_TO=whatsapp:+91XXXXXXXXXX
   ```

---

## 3️⃣ Run on Your Computer

### Prerequisites
- Python **3.11 or newer**

### Setup
```bash
# 1. Create and activate a virtual environment
python -m venv .venv

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create your .env file from the template and fill in your secrets
cp .env.example .env
```

### Usage
- **Preview the brief without sending to WhatsApp (`--dry-run`)**:
  ```bash
  python main.py --test --dry-run
  ```
- **Send a real test message right now (`--test`)**:
  ```bash
  python main.py --test
  ```
  *(Use `python main.py --test --ignore-history` if you want to test again immediately with the same 24h articles.)*
- **Run the daily 7:30 AM IST scheduler continuously**:
  ```bash
  python main.py
  ```

---

## 4️⃣ Free Hosting Options

### Option A: GitHub Actions (Recommended Free Option — No PC Needed)
A workflow file is already included at [.github/workflows/daily_brief.yml](.github/workflows/daily_brief.yml) with `cron: "0 2 * * *"` (**02:00 UTC = 7:30 AM IST**).

1. Push this project to a **private** GitHub repository (never commit `.env`, `data/`, or `logs/`).
2. In your GitHub repo, go to **Settings → Secrets and variables → Actions → New repository secret** and add:
   - `GEMINI_API_KEY`
   - `WHATSAPP_TO` (e.g. `whatsapp:+919876543210`)
   - `WHATSAPP_PROVIDER` (`meta` or `twilio`)
   - **If using Meta WhatsApp Cloud API (`WHATSAPP_PROVIDER=meta`, free tier):**
     - `META_WHATSAPP_TOKEN` (from [Meta for Developers](https://developers.facebook.com/) → WhatsApp → API Setup)
     - `META_PHONE_NUMBER_ID`
     - `META_TEMPLATE_NAME` *(optional: approved template name with `{{1}}` parameter for initiating messages outside the 24h window)*
   - **If using Twilio (`WHATSAPP_PROVIDER=twilio`):**
     - `TWILIO_ACCOUNT_SID`
     - `TWILIO_AUTH_TOKEN`
     - `TWILIO_WHATSAPP_FROM` (e.g. `whatsapp:+14155238886`)
     - `TWILIO_CONTENT_SID` *(optional)*
   - `NVD_API_KEY` *(optional)*
3. Go to the **Actions** tab → **Cyber Security Daily Brief** → **Run workflow** to test immediately.
4. GitHub Actions automatically caches `data/sent_items.db` between runs so sent links are not repeated.

> Note: GitHub scheduled crons may experience a few minutes of queue delay around peak UTC hours.

### Option B: Railway (Docker + Persistent Volume — Keeps Baileys With PC Off)
A `Dockerfile` is included so both Python and Node.js (Baileys) work automatically.

1. In [Railway](https://railway.app/), click **New Project → Deploy from GitHub repo** and pick `Perin1809/cyber-bot`.
2. In your service **Volumes** tab, mount a persistent volume at **`/app/data`** (this preserves your SQLite DB and WhatsApp QR session).
3. In **Variables**, add:
   - `WHATSAPP_PROVIDER=baileys`
   - `GEMINI_API_KEY=<your-key>`
   - `GEMINI_MODEL=gemini-3.5-flash-lite`
   - `WHATSAPP_TO=whatsapp:+91XXXXXXXXXX`
4. Link WhatsApp once by opening the Railway service shell (or deploying once with `node wa_bridge/send.mjs --auth`) and scanning the QR code, or uploading `data/baileys_auth` to `/app/data/baileys_auth`.
5. `APScheduler` in `main.py` runs continuously and sends daily at **7:30 AM IST**.

### Option C: Render (Docker Background Worker + Persistent Disk)
A `render.yaml` Blueprint is included in the repo.
1. In [Render](https://render.com/), create a **New → Blueprint** (or **Background Worker** with **Docker** runtime) connected to `Perin1809/cyber-bot`.
2. Attach a persistent disk at **`/app/data`**, add `GEMINI_API_KEY` and `WHATSAPP_TO` under **Environment**, and link your WhatsApp session once in the Render Shell (`node wa_bridge/send.mjs --auth`).
