# OCI Free ARM Instance Sniper

> **Frankfurt edition:** rotates through all three
> `eu-frankfurt-1` availability domains (one AD per minute), requests only
> **2 OCPU / 12 GB** (no smaller fallback), uses a **100 GB** boot volume, and
> names the instance `catcher`. Each run hunts for **330 minutes** (GitHub's
> job cap is 6 hours, leaving margin for setup and a late success), then
> **re-dispatches itself** if no instance was obtained, so hunting is
> continuous and does not depend on GitHub's cron. The hourly cron is only
> a backup trigger; runs queue behind the running hunt (one running, one
> waiting). To stop the hunt completely: (1) disable the workflow in the
> Actions tab first, so no new runs can be queued, then (2) cancel every
> running and waiting run of "OCI A1 Sniper". Cancelling only the running
> run is not enough, because a waiting run would start next. (A cancelled
> run does not dispatch a new one by itself.)
>
>
> Required secrets: `OCI_USER_OCID`, `OCI_TENANCY_OCID`,
> `OCI_FINGERPRINT`, `OCI_PRIVATE_KEY`, and `SSH_PUBLIC_KEY`.
> Optional but recommended: `OCI_COMPARTMENT_OCID`, `OCI_SUBNET_OCID`,
> `OCI_IMAGE_OCID`, and `OCI_AVAILABILITY_DOMAINS` (comma-separated AD names).
>
> **Telegram alerts are the only notification channel:** set
> `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` (create a bot with @BotFather,
> send it `/start`, then read your chat id from
> `https://api.telegram.org/bot<token>/getUpdates` — look for `"chat":{"id":...}`).
> You get a Telegram message when a run starts, when it finishes (with a
> summary), and when it catches the instance. Without these secrets you get
> no alert and the IP is never logged (public repo).
>
> **Run only one hunter at a time.** Disable the laptop/Lambda hunter before
> enabling this workflow, because Oracle's rate limit is shared by the whole
> tenancy and two hunters can also race to create duplicate instances.
>
> Note: GitHub can delay or drop scheduled runs under load, and it disables
> schedules in public repos after 60 days without repository activity.

Oracle Cloud's **Always Free ARM instance** (`VM.Standard.A1.Flex`, up to 2 OCPU / 12 GB RAM)
is often unavailable in popular regions such as Mumbai, Hyderabad, Frankfurt or Ashburn,
failing with **"Out of host capacity"**.

This project runs on **GitHub Actions** on a schedule, hunts for up to 330 minutes per
run and then starts the next run itself, retries the launch on an adaptive cadence, and as soon as Oracle has capacity it creates the instance and **sends you the details on Telegram**. After success the workflow **disables itself**.

- Free: GitHub Actions minutes are unlimited for public repositories
- No PC or server has to stay on
- Safe in a public repo: no OCIDs, IPs or keys are ever printed to the logs

---

## How it works

1. Checks whether an instance with the same name already exists (if so, it stops). During the
   hunt this check repeats only every 10 attempts (and immediately after any ambiguous network
   or server error), because Oracle's rate limit is shared and every extra call competes with
   the launch attempts.
2. Auto-detects all availability domains, a public subnet and the latest Ubuntu 24.04 ARM image.
3. Rotates one availability domain per attempt and tries `2 OCPU/12 GB` only.
4. The attempt interval adapts to Oracle's unpublished rate limit: it starts at 40 s
   (exact start-to-start, API call time counts inside the period), shrinks 1% after every
   accepted attempt down to a 20 s floor, and grows 40% with a cooldown after a
   `429 TooManyRequests`, retrying the same availability domain next since that domain
   was never probed. The hunt thus rides just under the real limit.
5. On success it waits until the instance is `RUNNING`, sends the public IP and OCID **by Telegram
   only**, and disables the workflow.

---

## Setup

### 1. Get your own copy
**Fork** this repository (or copy the files into a new repository). On a fork, open the
**Actions** tab and click *"I understand my workflows, go ahead and enable them"*.

> Keep the repository **public** so Actions minutes stay free. Secrets remain encrypted and
> hidden in public repositories. For private repositories see [Private repositories](#private-repositories).

### 2. Create an OCI API key
1. OCI Console → profile icon (top right) → **My profile** → **API keys** → **Add API key**
2. Select **Generate API key pair**, click **Download private key** (`.pem`), then **Add**
3. From the *Configuration file preview*, note `user`, `fingerprint`, `tenancy` and `region`

### 3. Create a network
OCI Console → **Networking → Virtual Cloud Networks → Start VCN Wizard →
Create VCN with Internet Connectivity**. The script finds the public subnet automatically.

### 4. Create an SSH key (works on Windows PowerShell, Linux and macOS)
```bash
ssh-keygen -t rsa -b 4096 -f oci_ssh
```
- Contents of `oci_ssh.pub` → secret `SSH_PUBLIC_KEY`
- Keep `oci_ssh` (the private key) safe on your machine; you log in with it. **Never commit it.**

### 5. Create a Telegram bot
1. Open **@BotFather** in Telegram → `/newbot` → copy the bot token
2. Open your new bot and send it `/start` (required, or Telegram refuses delivery)
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser and copy
   the number in `"chat":{"id":...}` — that is your chat ID

### 6. Add the GitHub secrets
Repository → **Settings → Secrets and variables → Actions → New repository secret**

| Secret | Value | Required |
|---|---|---|
| `OCI_USER_OCID` | `user` from the configuration preview | Yes |
| `OCI_TENANCY_OCID` | `tenancy` from the configuration preview | Yes |
| `OCI_FINGERPRINT` | `fingerprint` from the configuration preview | Yes |
| `OCI_PRIVATE_KEY` | full contents of the downloaded `.pem`, including the BEGIN/END lines | Yes |
| `SSH_PUBLIC_KEY` | contents of `oci_ssh.pub` | Yes |
| `TELEGRAM_BOT_TOKEN` | token from @BotFather | For alerts |
| `TELEGRAM_CHAT_ID` | your numeric chat ID | For alerts |
| `OCI_KEY_PASSPHRASE` | only if your API key has a passphrase | No |
| `OCI_COMPARTMENT_OCID` | defaults to the root compartment (tenancy) | No |
| `OCI_SUBNET_OCID`, `OCI_IMAGE_OCID`, `OCI_AVAILABILITY_DOMAIN` | empty = auto-detect | No |

Optional **Variables** (same page, *Variables* tab). These are not secret and are visible in logs:

| Variable | Default | Meaning |
|---|---|---|
| `OCI_REGION` | `eu-frankfurt-1` | your home region |
| `SHAPE` | `VM.Standard.A1.Flex` | instance shape; `VM.Standard.E2.1.Micro` (free AMD) is handy for a test run |
| `SHAPE_CONFIGS` | `2:12` | `OCPU:RAM_GB` size (Flex shapes only) |
| `BOOT_VOLUME_GB` | `100` | boot disk size (Always Free total is 200 GB) |
| `DISPLAY_NAME` | `catcher` | instance name |
| `RUN_MINUTES` | `330` | how long one run keeps retrying (workflow `timeout-minutes: 360`, GitHub's 6-hour cap) |
| `RETRY_INTERVAL_SECONDS` | `60` | delay between attempts (don't go lower) |

### 7. Run it
**Actions → OCI A1 Sniper → Run workflow.** The log looks like this:
```
[10:01:12] Using image: Canonical-Ubuntu-24.04-aarch64-...
[10:01:13] Region eu-frankfurt-1 | VM.Standard.A1.Flex | trying: 2 OCPU/12 GB | rotating 3 AD(s)
[10:01:14] #1 2 OCPU/12 GB: out of capacity
```
After that each run starts the next one itself (the hourly schedule is only a backup). To stop the hunt completely: (1) disable the workflow in the Actions tab first, so no new runs can be queued, then (2) cancel every running and waiting run of "OCI A1 Sniper". Cancelling only the running run is not enough, because a waiting run would start next. When you get the Telegram success message, connect with:
```bash
ssh -i oci_ssh ubuntu@<PUBLIC_IP>
```
(Oracle Linux images use the user `opc` instead of `ubuntu`.)

---

## Security

- **Never commit keys.** `.gitignore` already blocks `.pem`, `oci_ssh*`, `.oci/` and `.env`.
  Check `git status` before every commit.
- **Actions logs of public repositories are public.** Every account-specific value is therefore
  a *secret* (secrets are masked in logs; variables are not), and the script strips OCIDs and IPs
  from everything it prints.
- **Forks never receive your secrets.** The workflow has no `pull_request` trigger, and scheduled
  workflows are disabled on forks by default.
- **If something leaks:** delete the API key in the OCI Console and create a new one, and revoke
  the Telegram bot token with @BotFather. Removing it from git history is not enough;
  the credential itself must be revoked.

---

## Tips

- **Upgrading to Pay As You Go** is widely reported to make A1 capacity much easier to get. You are
  not charged while you stay within the Always Free limits (A1: 2 OCPU / 12 GB total since mid-2026; 200 GB block
  storage), but set up a **budget alert** (Billing → Budgets) just in case.
- GitHub disables scheduled workflows after 60 days without repository activity. Re-enable it from
  the Actions tab if needed.
- To run again later: **Actions → OCI A1 Sniper → Enable workflow**.

### Private repositories
Private repositories get 2,000 free Actions minutes per month. Set the variable `RUN_MINUTES=1`
and change the cron in `.github/workflows/oci-sniper.yml` to `*/30 * * * *`, otherwise the
minutes run out quickly.

## Running locally or on a Linux server
```bash
pip install -r requirements.txt
export OCI_USER_OCID=... OCI_TENANCY_OCID=... OCI_FINGERPRINT=...
export OCI_PRIVATE_KEY="$(cat ~/.oci/oci_api_key.pem)"
export SSH_PUBLIC_KEY="$(cat oci_ssh.pub)"
# A large RUN_MINUTES makes the script loop until it gets an instance
RUN_MINUTES=100000 python oracle_sniper.py
```
---

