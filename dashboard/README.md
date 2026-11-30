# SOC Dashboard

Web dashboard for the Network Security AI Agent, built with Next.js. It
talks to the agent's HTTP API (`src/api.py`) running on the sensor machine.

| Page | What it does |
|---|---|
| Overview | Totals and the latest serious threats |
| Detections | Every analyzed flow, with a filter by threat level |
| Analyze | Upload a capture to analyze it or to train the model |
| Live capture | Start and stop capture on a network interface |
| Blocklist | Block and unblock IP addresses |
| Activity | What the agent did: alerts, blocks, log entries |
| Settings | The sensor's settings (read-only) |

## Run it locally

You need Node.js 20.9 or newer, and the agent's API running
(`python -m src.api` in the main folder, with `SOC_API_KEY` set in `.env`).

```bash
npm install
cp .env.example .env.local
node scripts/hash-password.mjs   # asks for a password, prints two lines
```

In `.env.local`:

1. Paste the two printed lines (`DASHBOARD_PASSWORD_HASH`, `SESSION_SECRET`).
2. Set `SOC_API_KEY` to the same value as on the sensor.

Then start it and sign in with your password:

```bash
npm run dev   # http://localhost:3000
```

## Deploy on Vercel

1. Import the repository and set **Root Directory** to `dashboard`.
2. Add the same variables under Environment Variables. `SOC_API_URL` must be
   the sensor's `https://` address.
3. Deploy.

Vercel limits uploads to about 4.5 MB. Analyze larger captures on the sensor.

## Security

- The API key stays on the server. The browser only talks to the dashboard.
- Only a scrypt hash of the password is stored.
- Sessions are signed, HTTP-only cookies that expire (8 hours by default).

## Checks

```bash
npm run typecheck
npm run lint
npm run build
```
