# مُسَاعِد (Musaed) — notes for Claude

## Working with the owner
- Talk to the owner in Egyptian Arabic, simply — they are a physiotherapist, not a developer.
- **Ship changes yourself.** When the owner asks for a change: make it, check it, open a PR, and
  merge it into `main` yourself — do not wait for the owner to press Merge. Then tell them it is
  live and how to test it.
- Still ask first before anything that could delete or corrupt real clinic data
  (database migrations that drop/alter data, bulk deletes, payment/accounting logic rewrites).
- After merging, give the owner a short, safe way to test that does not create fake revenue
  (e.g. open WhatsApp but don't press send).

## How the system is laid out
- This repo is the **frontend shared by all clinics**, served by GitHub Pages at
  `app.musaedapp.com`. Merging to `main` makes a change live for **every** clinic within minutes.
- `clinics.json` maps a clinic code to that clinic's backend URL.
- Each clinic has its own backend (copy of `server.js` on its own Render), its own Supabase and
  its own accounts under the clinic's email. Keep `server.js` identical across clinics.
- Every clinic gets the full app like Empower (owner's decision, Nov 2026): the booking / hr / team /
  docs flags are ignored by the app. Still per clinic in `booking_settings.data.features`:
  `branches` (opt-in) and `patientLink` (server: patient page + link in confirmations).
- `demo.html` is a separate demo copy with fake data; it is not kept in sync with `index.html`.

## Clinic subscriptions (billing)
Monthly, after a free trial. Per clinic in `clinics.json` -> `plan`:
`{ "trialStart": "YYYY-MM-DD", "trialDays": 14, "paidUntil": null }`. The `#planBanner` script shows the
clinic OWNER only (not doctors/secretaries) a small pill in the header ("13 days left"; tap = details):
trial countdown, then "Trial ended · Pay", and once `paidUntil` is set: renewal reminder 3 days before it and
"overdue" after it. It never locks the app. When the owner says a clinic paid, set `paidUntil` to the next due date.
Hidden "Musaed clinics" page (all clinics' trial/payment status): press and hold the مُسَاعِد logo 2 s. It opens
only for the app owner's account (SHA-256 of their email in `ADMIN_EMAIL_SHA256`; never put the email in the code).
| Clinic code | Trial started | Trial days | First payment due |
|---|---|---|---|
| PHYSIOHUB (Physio Hub) | 2026-12-12 | 14 | 2026-12-26 |

## Staff offers (secret)
Job offers sent to doctors (salary etc.): hold the مُسَاعِد logo 2 s → clinic owner gets "🔒 Staff offers"
(app owner: button at the bottom of "Musaed clinics"). Stored on the clinic's server, `booking_settings` row id 7,
owner-only `/api/staff-offers`. Never put offer text or salaries in this repo (it is public).

## Staff pay notes (Empower)
- Dr. Sherif: fixed 3,500 + 500 KPIs + 50 per hour (counted per session). He gets fixed + KPIs every month,
  even with no sessions on the schedule. Pay rule: "Fixed monthly + amount per session", KPIs 500,
  "Pay fixed + KPIs even with no sessions" ticked (`kpi`, `always_pay` on the rule; server keeps them).

## New clinic checklist / clinic data access
- Claude has NO access to any clinic's Supabase (owner's decision, also to keep the owner's own
  Supabase free-plan quota for `musaed-support`). For clinic data problems, diagnose from the code
  and the clinic's server, then give the owner SQL to paste in that clinic's SQL Editor.
- Accounts for a new clinic (decided Nov 2026): do NOT make a Gmail per clinic (needs a phone number).
  Use a forwarding alias on the owner's domain, e.g. `<clinic>@musaedapp.com` (Namecheap free Email
  Forwarding -> owner's main inbox), to sign up Supabase / Render / GitHub with email + password
  (no "Sign in with Google" for these). Clinic doctors still sign in to the app with their own personal
  Gmail. Deploy the backend straight from the main backend repo; avoid per-clinic forks/collaborators.
- New clinic: run `sql/clinic_base_schema.sql` (includes the `service_role` grants; without them the
  server fails with "permission denied for table ..."; one-off fix: `sql/fix_service_role_grants.sql`).
  On Render, `SUPABASE_URL` must be `https://<ref>.supabase.co` (`.co`, not `.com`) and
  `SUPABASE_SERVICE_KEY` the secret/service_role key. Add the code to `clinics.json`.
  First sign-in creates a `pending` doctor (calendar empty, no Stats/Booking). The owner then opens
  Settings → "First time setting this clinic up?" and enters the Render env `OWNER_SECRET`
  (`/api/doctors/bootstrap-owner`) to become owner.
- The confirmation message only carries the patient follow-up link (`/me/<token>`) when the clinic has
  `features.patientLink = true` in `booking_settings` id 2 (the "Make setup SQL" seed now sets it).
- Push notifications (server `pushAppointmentChange` / `pushOnlineBooking` → gateway Edge Function
  `push-gateway` in musaed-support, log table `push_log`): the visit's doctor AND every owner get each
  change (not the person who made it); online bookings push too. The app re-asks doctors to turn
  notifications on at every app open until they do; once allowed, it silently re-subscribes.
- Invite link for a clinic's doctors: `https://app.musaedapp.com/?clinic=CODE` (picks the clinic, no code typing).
- Quick server check without touching data: POST `/api/auth/login` with a fake email should return
  401 "Wrong email or password" ("fetch failed" = wrong SUPABASE_URL; "permission denied" = grants).

## Support system ("عندي مشكلة") — plan and status
Goal: a doctor at any clinic hits a problem while the owner is away, writes it in the app, and
Claude reads it, answers or fixes it, and the doctor sees the reply in the app.

Design (decided with the owner):
- Reports live in the **owner's own Supabase account**, project `musaed-support` — never in a
  clinic's Supabase, so Claude never needs access to patient data. Connect Claude's Supabase
  connector to that account only (not to Empower's).
- The shared frontend talks to it directly with the project's **publishable key** (public by
  design). No `server.js` / Render change is needed, and every clinic gets it automatically.
- `support/schema.sql`: table `support_reports` (RLS on, no policies, no grants to anon) plus two
  security-definer functions the app may call: `submit_support_report` and
  `support_report_status` (a device sees only the replies to the report ids it holds).
- Frontend: `#supportWidget` script at the end of `index.html` — floating "?" button (only when
  signed in), form, list of the doctor's own reports with replies, red dot on new replies; it
  attaches clinic code/name, doctor email/name, current page, user agent and the last 10 JS
  errors. It stays hidden while `SUPPORT_URL` / `SUPPORT_KEY` in that script are empty.

Steps:
1. [done] Schema file + widget code (hidden).
2. [done] Create Supabase account with own email, project `musaed-support`, connect it to Claude.
3. [done] Run `support/schema.sql` in `musaed-support`, put its URL + publishable key in the
   widget, test, merge. Project ref: `qprxyvvtqhtdzidzrcwi` (eu-central-1).
4. [done] Telegram alert to the owner on each new report: `support/telegram.sql` (trigger →
   pg_net) → Edge Function `support/functions/support-telegram` (deployed, verify_jwt off, does its
   own checks). Bot `@musaed_support2_bot`; token is the Edge Function secret `TELEGRAM_BOT_TOKEN`
   (never in the repo); owner's chat id is learned from their first message and kept in
   `support_config`.
5. [done] Scheduled task "Musaed support triage" (fresh session, every 2h 10:13–22:13 Cairo).
   Tasks can't get the Supabase connector, so it reads/writes reports via REST: the musaed-support
   secret key is a network secret on the "Zaki" environment (header `apikey`, injected by the proxy).
   Its prompt first curls for `status=eq.new` and stops if `[]`; otherwise follows `support/TRIAGE.md`.
   Also: pg_cron `support-daily-reminder` sends a Telegram nudge at 21:00 Cairo if reports wait.
   When the owner writes "شوف الشكاوى", follow `support/TRIAGE.md` in that session.

## Render blocked in Egypt (since 29 Dec 2026)
- Phones in Egypt time out on the clinic servers (`*.musaedapp.com` → Render IPs 216.24.57.16/.18). Backup route:
  Edge Function `clinic-proxy` in musaed-support (`/functions/v1/clinic-proxy/<clinic host>/<path>`, only
  `*.musaedapp.com`, verify_jwt off, stores nothing). The app probes the direct server at load (7 s) and rewrites
  `fetch` to the proxy when it fails (`musaedBackendRoute()`), 6 h, re-tested each open.
- Patient links (follow-up /me, /book, /pay, /intake) are made with `patientPageUrl(path)` →
  `app.musaedapp.com/go.html?h=<host>&p=<path>`, which loads the server page directly or through the proxy.
  Links sent before 30 Dec point straight at the server and only open when it is reachable.
- Still direct: the Musaed Bank Android app, Telegram webhooks, `/apply`, `/onboard`.

## UI rules
- Date fields: never `<input type="date">` (the phone shows its old native picker). Use a text input with
  `inputmode="none"` and call `makeDateInputCustom(id)` so it opens the app's own calendar picker.
  (A safety net in `#docsPlus` also converts any `type="date"` it finds, including ones added later.)

## Checks before merging
- Extract the inline `<script>` blocks from `index.html` and run `node --check` on each.
- `node --check server.js` if the backend changed.

