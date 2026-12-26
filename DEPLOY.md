# Deploy ScopeGuard for $0

Everything in this folder is a static zero-dependency web app—no build step, database, or paid server required.

## 1. Replace Placeholder Contact Email (2 min)
Search for `support@yourdomain.com` in:
- `privacy.html`
- `terms.html`
- `refund.html`

Replace it with your active email (and add your real name or business name).

## 2. Deploy Free (Pick One)

### Option A — Cloudflare Pages (Recommended, $0)
1. Push this folder to a GitHub repo.
2. Open **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
3. Leave Build command empty and set **Build output directory** to `/`.
4. Deploy — you get a live `https://scopeguard-xxx.pages.dev` URL with automatic HTTPS and `_headers` security headers (`connect-src 'none'` enforces zero data upload!).

### Option B — Vercel ($0)
1. Open **vercel.com/new**, import your GitHub repo.
2. Framework preset: **Other**. Leave Build command empty.
3. Deploy — `vercel.json` applies strict CSP headers automatically.

### Option C — GitHub Pages ($0)
1. Repo **Settings → Pages → Build and deployment**.
2. Source: **Deploy from a branch** → `main` / `/ (root)` → Save.

## 3. Turn On Real Revenue (Free Upfront)
1. **Fastest cash (no domain needed):** Create a free **Cal.com** link (`15-min Free MCP Risk Review`) and invoice founding audits ($300–$500) via **Paystack** or **Polar.sh**.
2. **Digital Starter Pack ($79–$149):** Bundle `cli/`, `examples/scopeguard-ci.yml`, and `starter-pack/*.md` into a zip file and upload to **Polar.sh** or **Creem** (note: Creem requires your own custom domain + Privacy/Terms/Refund pages for payout approval).
3. Replace the preview modal CTA in `src/app.js` with your real Polar/Creem/Cal.com URLs.

## 4. Verify Before Sharing
```bash
npm test
node cli/scopeguard.mjs examples/sample-mcp.json
```
