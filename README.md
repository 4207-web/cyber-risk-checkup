# Cyber Risk Checkup (public site)

This repo holds **only code**. It never holds client data or the checklist rules.

- **Public site:** `index.html` (landing page), `quick-check/` (5-minute check), `email-security/` (SPF, DKIM and DMARC explained).
- **Assessor portal:** `assessor/`. Runs in the browser. It signs in to the private repo `cyber-risk-checkup-data` with a fine-grained GitHub token, loads the rules from `rules/rules.json` there, and saves each assessment to `assessments/` as a commit. Every change is also kept on the device, and **Save to file / Load file** give a JSON backup you can open anywhere.

Live at https://4207-web.github.io/cyber-risk-checkup/ (portal: `/assessor/`).

## Settings

Contact email, owner name and the booking link are in `assets/config.js`. Put the Microsoft Bookings link in `bookingUrl` when it exists; until then "Pick a time" opens an email.

## Headshot

Upload a photo named exactly `headshot.jpg` to the `assets/` folder. It replaces the "BC" initials in the homepage's "Who you'll be working with" section. A square photo of about 600 x 600 pixels works best.

## Custom domain later

1. Buy the domain, then in this repo: Settings → Pages → Custom domain, enter it and save (GitHub adds a `CNAME` file).
2. At the registrar, add the DNS records GitHub shows (four `A` records for the bare domain, or a `CNAME` to `4207-web.github.io` for `www`).
3. Tick **Enforce HTTPS** once the certificate is issued.
4. The portal keeps its data per web address, so after the move use **Connection** once on the new address. Assessments already synced to GitHub reappear automatically.

## Token safety

The token is stored in this browser only and is sent only to api.github.com. Give it access to the data repo alone with Contents read and write, and set an expiry. **Connection → Sign out** removes it.
