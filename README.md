# IPTrace

IPTrace is a consent-based Flask learning project for server-observed public IP intelligence. It performs no geolocation request and saves no visitor record until the visitor explicitly opts in.

IP geolocation is an estimate based on network/provider data. It is not GPS, a device location, a street address, or a precise home location. IPTrace does not use browser fingerprinting, GPS, passwords, Firebase Analytics, or hidden tracking.

## Requirements

- Python 3.10+
- A Firebase project with Firestore enabled
- Firebase Admin credentials available to the backend (never put these in frontend code or source control)
- Optional IPinfo token for higher API limits

The Firebase web configuration shared with this project is intended for Firebase client SDK setup and is not an Admin credential. This application uses only the server-side Firebase Admin SDK. It does not need `npm install firebase` or `firebase-tools`.

## Local installation

1. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. Install Python dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env`. Set a unique secret and admin password hash:

   ```powershell
   Copy-Item .env.example .env
   py -c "import secrets; print(secrets.token_urlsafe(48))"
   py -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('use-a-unique-password'))"
   ```

   Put those outputs into `FLASK_SECRET_KEY` and `ADMIN_PASSWORD_HASH`. Change `ADMIN_USERNAME`. For local HTTP only, use `COOKIE_SECURE=false`; use `true` behind HTTPS.

4. Create or select your Firebase project (the supplied project ID is `fetch-1e487`) in the Firebase console, enable Firestore in Native mode, and create a service account under **Project settings → Service accounts**. Download its key to a location outside this project. Set `GOOGLE_APPLICATION_CREDENTIALS` to that absolute path. Alternatively configure Google Application Default Credentials in the trusted runtime environment.

5. Deploy the restrictive rules and TTL configuration:

   ```powershell
   npm install -g firebase-tools
   firebase login
   firebase use fetch-1e487
   firebase deploy --only firestore:rules,firestore:indexes
   ```

   Firestore client rules deny all direct client access. Flask Admin SDK access is authorized using the server's service account. In Firestore console, confirm the `visitor_logs` collection's `expires_at` field has TTL enabled (the Firebase CLI may not apply TTL field overrides in all CLI versions); TTL is asynchronous, so expired entries may remain briefly.

6. (Optional) Create an IPinfo token and set `IPINFO_TOKEN`. IPinfo is called only after the visitor consents. Its service receives the observed IP for the requested lookup; review its current terms and privacy practices before production use.

7. Start the development server:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   py app.py
   ```

   Open `http://127.0.0.1:5000`. Do not use Flask's development server for production.

## Configuration and visitor IP detection

See `.env.example` for all variables. On Render, IPTrace accepts `CF-Connecting-IP` when the immediate TCP peer (`REMOTE_ADDR`) belongs to Cloudflare's published proxy networks, or is loopback while Render's automatically set `RENDER=true` environment marker is present. Render may forward public ingress requests to the app over loopback. In either case, the app validates both addresses with Python's `ipaddress` module and accepts only a globally routable visitor address. `X-Forwarded-For` is never used. Missing or invalid headers, non-public visitor addresses, and requests not arriving through a trusted ingress are rejected for IP detection; the home page shows the address as unavailable and a lookup cannot proceed. Rejected detection is logged without logging either IP address.

The trusted ingress CIDRs are embedded in `app.py` from Cloudflare's published lists: [IPv4](https://www.cloudflare.com/ips-v4) and [IPv6](https://www.cloudflare.com/ips-v6). Review and update these lists if Cloudflare changes them; unknown peers fail closed. This check is intended for Render's Cloudflare-protected public ingress, not for arbitrary reverse proxies. Local development requests do not arrive from those ranges, so the IP appears as unavailable locally; that is expected.

Visitor IP detection does not trigger geolocation or persistent logging by itself. A lookup and Firestore record are still created only after explicit consent.

The application accepts only valid globally routable IPv4/IPv6 addresses for lookups. Local/private addresses are shown as unavailable rather than sent to a geolocation provider. An explicit consent POST is protected by CSRF and rate-limited. Admin routes require a password hash and use the signed, HTTP-only session cookie.

### Render setup

Deploy from the repository root (leave Render's **Root Directory** blank). Use `pip install -r requirements.txt` as the build command and `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4` as the start command. Set `COOKIE_SECURE=true` and configure the Firebase service-account secret file path in `GOOGLE_APPLICATION_CREDENTIALS`.

No `TRUSTED_PROXY_COUNT` setting is required. Deploy normally; Render sets `RENDER=true` automatically. The app allows Render's local loopback proxy only in that environment, and still requires a valid `CF-Connecting-IP`. It also accepts connections arriving directly from Cloudflare's published ingress networks. After deploy, load the home page and compare its displayed IP with an IP-check service from the same network. If it shows "Unavailable", check Render logs for a `Client IP detection rejected` warning and confirm that the header is being supplied; do not fall back to trusting `X-Forwarded-For`.

## Production deployment

- Terminate HTTPS at a maintained load balancer/reverse proxy and set `COOKIE_SECURE=true`.
- Run with a production WSGI server, for example `gunicorn --workers 2 --bind 0.0.0.0:8000 app:app`.
- Configure `RATELIMIT_STORAGE_URI` to a shared Redis service for multi-worker deployments; the default in-memory backend is suitable only for local/single-process use.
- Configure a strong `FLASK_SECRET_KEY`, administrator hash, project ID, and workload identity/service-account credentials through the platform's secret manager.
- Never commit `.env` or service-account JSON. Give the service identity only the Firestore permissions it needs; Admin SDK access bypasses Firestore client rules.
- Configure the trusted proxy count and network boundary deliberately. Use provider-level HTTPS, request limits, log retention, and monitoring.
- Firestore records have `expires_at` set according to `RETENTION_DAYS`; enable Firestore TTL on that field. The administrator can also delete individual/all records.
- Leaflet and map tiles use OpenStreetMap; a map view causes the browser to request tiles from OpenStreetMap. Use an appropriate tile provider/policy for production traffic.

## Admin dashboard

Visit `/admin/login` with the configured username and password. The dashboard shows record counts, IPv4/IPv6 totals, country/city distributions, recent records, ISP/ASN data, search/filter, and approximate locations. Admin actions use CSRF-protected POST requests.

## Tests

Run focused tests with:

```powershell
py -m unittest discover -s tests -v
```
