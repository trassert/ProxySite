# MTProto Proxy Hub

<p align="center">
<a href=https://t.me/lumintoch><img src=https://img.shields.io/badge/Sponsored%20by-Luminto-purple?style=for-the-badge&logo=githubsponsors&logoColor=white></a>
<img src="https://img.shields.io/badge/Python-blue?style=for-the-badge&logo=python&logoColor=white" alt="Badge">
<img src="https://img.shields.io/badge/Ruff-FFC131?style=for-the-badge&logo=ruff&logoColor=white" alt="Badge">
</p>

Community-driven Telegram proxy aggregator with real-time ping monitoring, voting system, and automatic cleanup.

## Features

- **Proxy Aggregation**: Add and manage MTProto and WEB proxies from multiple sources
- **Real-time Ping Monitoring**: Verifies the proxy protocol itself (FakeTLS HMAC or MTProto `req_pq`), with TCP-only results shown as warnings
- **Voting System**: Like/dislike proxies to help community find the best ones
- **Automatic Cleanup**: 
  - Removes most disliked proxies (5+ dislikes) every 30 minutes
  - Removes proxies that have been down for 5+ days
- **QR Code Support**: Generate QR codes for quick Telegram proxy connection
- **Bulk Import**: Parse and add multiple proxies from text
- **Proxy Notes**: Add an optional 200-character label to manual proxies and edit it later
- **Responsive Design**: Material Design 3 UI with dark/light theme support
- **Useful logging**: System logs use `logs/YYYY-MM-DD-system.log`; HTTP access logs use `logs/YYYY-MM-DD-access.log`. Secrets and full proxy links are excluded from log messages.

### Ping Checking

MTProto entries are checked at the protocol level:

- `ee` FakeTLS proxies must answer with a TLS ServerHello whose HMAC was produced with the proxy secret.
- `dd` and plain proxies must complete an obfuscated2 handshake and return a valid `resPQ` for `req_pq_multi`.

A port that only accepts TCP connections is reported as a WARNING fallback, never as a working proxy. WEB entries use the HTTPS bridge GET endpoint.

### Sponsor-channel detection

Telegram reports a sponsored channel through `help.getPromoData` to an authorized user account connected through the proxy. When enabled, the sponsor worker reuses the scraper session to probe proxies and shows the channel name or `No` on each card.

The feature is opt-in and requires `api_id`/`api_hash` plus a session created with `uv run gensession.py`:

```yaml
sponsor:
  enabled: true
  check_interval_seconds: 300
  checks_per_poll: 1
  refresh_interval_seconds: 2592000
```

Proxies that cannot be checked show no badge. Traffic of the configured user account passes through the probed proxies.

### Background Workers

#### Ping Worker
- Runs every 5 minutes
- Checks all proxies using their protocol-specific GET check
- Updates ping status (OK/WARNING/FAILED)
- Skips recently failed proxies (2 hour cooldown) to reduce load

#### Sponsor Worker
- Checks one proxy every five minutes by default and rechecks each proxy monthly
- Only uses recently verified MTProto proxies; skips TCP-only fallbacks
- Detects sponsored channels through the authorized user session
- Disabled unless `sponsor.enabled` is `true` and a session exists

#### Cleanup Worker
- Runs every 30 minutes
- Deletes the most disliked proxy if it has 5+ dislikes
- Deletes all proxies that have been in FAILED status for 5+ days
- Updates last_cleanup timestamp in stats

## Installation

### Requirements

- Python 3.11+
- SQLite (included via aiosqlite)

### Setup

```bash
uv sync
```

### Running

```bash
python main.py
```

The application will be available at `http://localhost:8000`

## API Endpoints

### GET `/`
Main HTML page with proxy list

### GET `/api/proxies`
Get list of proxies
- Query params: `sort` (likes/ping/newest), `limit`, `offset`

### POST `/api/proxies`
Add a single proxy
- Body: `{ "server": "...", "port": ..., "secret": "...", "note": "optional label" }`

### POST `/api/proxies/parse`
Parse proxy links from text
- Body: `{ "text": "tg://proxy?..." }`

### POST `/api/proxies/bulk`
Parse and add multiple proxies
- Body: `{ "text": "multiple links..." }`

### POST `/api/vote`
Vote on a proxy
- Body: `{ "proxy_id": ..., "vote_type": "like"|"dislike" }`

### GET `/api/votes`
Get all current user's votes in one request (used during page load)
- Returns: `{ "votes": { "123": "like", "456": "dislike" } }`

### GET `/api/stats`
Get aggregate statistics

### POST `/api/ping/{proxy_id}`
Manually trigger ping check for a proxy

### PATCH `/api/proxies/{proxy_id}/note`
Update or clear a proxy note. Requires the configured app password.
- Body: `{ "password": "...", "note": "provider or location" }`

### POST `/api/add-proxy`
Add proxy via API (supports both single and bulk)
- Body: `{ "server": "...", "port": ..., "secret": "..." }` or `{ "links": "..." }`

## Database Schema

### proxies
- `id`: Primary key
- `server`: Hostname or IP
- `port`: Port number
- `secret`: Hex secret (32-512 chars)
- `note`: Optional label, up to 200 characters
- `likes`: Vote count
- `dislikes`: Vote count
- `ping_ms`: Last ping in milliseconds
- `ping_status`: OK/WARNING/FAILED/PENDING
- `tcp_ok`: TCP connection success
- `dns_ok`: DNS resolution success
- `created_at`: Creation timestamp
- `last_checked`: Last ping check timestamp

### votes
- `id`: Primary key
- `proxy_id`: Foreign key
- `voter_id`: Cookie-based voter ID
- `vote_type`: like/dislike
- `created_at`: Vote timestamp

### stats
- Single row tracking last cleanup time

## Proxy Link Formats

Supported formats for parsing:
- `tg://proxy?server=...&port=...&secret=...`
- `https://t.me/proxy?server=...&port=...&secret=...`
- `tg://webproxy?server=...&secret=...`
- `https://t.me/webproxy?server=...&secret=...`

WEB proxies use port `443` implicitly. Their bridge capability is derived from the hostname and decoded MTProxy secret; `ee` TLS-emulation secrets are not supported by the WEB transport.
## Configuration

Configuration is loaded from `config.yml` using [sycm](https://github.com/trassert/sycm). Shipped defaults live in `defaults/config.yml`; on first run `config.yml` is created from them automatically.

Example `config.yml`:

```yaml
app:
  debug: false
  password: ""

logging:
  level: INFO
  file: "logs/{time:YYYY-MM-DD}-system.log"
  access_file: "logs/{time:YYYY-MM-DD}-access.log"
  rotation: "10 MB"
  retention: "7 days"

telegram:
  enabled: false
  api_id: 123456
  api_hash: "your_api_hash"
  session_name: proxyhub
  channels:
    - telemtrs
    - "@your_channel_id"

sponsor:
  enabled: false
```

### Telegram proxy ingestion

When `telegram.enabled` is `true`, the app will start a Telethon client at startup and listen for new messages in configured Telegram channels.

- Only authorized channels listed in `config.yml` are processed.
- New message text is parsed for `tg://proxy` and `https://t.me/proxy` links.
- Default channels include `telemtrs`, `telemt_free_proxy`, `telemtfreeproxy`, and `ProxyMTProto`; configured channels are added to that list.
- Valid proxies are added automatically to the database.

### Notes

- `api_id` and `api_hash` are required when Telegram ingestion is enabled.
- Session files are stored under `.session/`.
- If Telegram is disabled, the app still works with manual and bulk proxy import.
