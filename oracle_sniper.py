"""
OCI Always Free A1 "sniper".

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then sends you the details on Telegram. Designed to run from GitHub Actions on a cron, but
works the same on any Linux box.

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, emails or names of your resources. Everything
it logs goes through redact(), and the sensitive details are sent only by Telegram.

All configuration comes from environment variables (see README.md).
"""

import json
import os
import re
import urllib.error
import urllib.request
import uuid
import sys
import time
from datetime import datetime, timedelta, timezone

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"https?://\S+"), "[url]"),  # SDK errors embed OCIDs in URLs
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "eu-frankfurt-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail("SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-rsa'). "
         "It looks like a private key was pasted - never use the private key here.")

SUBNET_OCID = env("OCI_SUBNET_OCID")                  # auto-detected if empty
IMAGE_OCID = env("OCI_IMAGE_OCID")                    # auto-detected if empty
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # legacy single-AD override
AVAILABILITY_DOMAINS = env("OCI_AVAILABILITY_DOMAINS")  # comma-separated; auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
# Only the full free size is requested (owner's choice: no 1 OCPU / 6 GB
# fallback). The size rotation below still works if more sizes are configured.
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "2:12"))
# Fixed shapes (e.g. VM.Standard.E2.1.Micro) take no size; try them once per attempt.
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
DISPLAY_NAME = env("DISPLAY_NAME", "catcher")
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

# Seconds between attempt STARTS (not sleep-after-response), so the hunt
# probes on an exact cadence and the API call time counts inside the period.
# Oracle does not publish the launch rate limit and it can move, so the
# interval adapts AIMD-style (like TCP congestion control): every accepted
# attempt (a capacity reply means the request got through) shrinks it by
# 1%, every 429 grows it by 40% with a cooldown. The hunt therefore
# rides just under the real limit instead of guessing a fixed number.
RETRY_INTERVAL = float(env("RETRY_INTERVAL_SECONDS", "40"))
MIN_INTERVAL = float(env("MIN_INTERVAL_SECONDS", "20"))
MAX_INTERVAL = float(env("MAX_INTERVAL_SECONDS", "90"))
# Oracle's rate limit is shared by the whole tenancy, so every extra API
# call competes with the launch attempts themselves. The existing-instance
# check therefore runs only every N attempts (plus immediately after any
# ambiguous outcome - network error, 5xx, reclaimed instance - where a
# launch might secretly have succeeded). A capacity/429/limit reply is a
# definite "nothing was created", so it needs no check.
EXISTING_CHECK_EVERY = max(1, int(env("EXISTING_CHECK_EVERY_ATTEMPTS", "10")))
# GitHub-hosted jobs are capped at 6 hours (timeout-minutes: 360). Hunting
# for 330 min leaves margin for setup, wait_until_running (up to 10 min) and
# the Telegram/disable steps, so a late success still completes cleanly.
# The workflow re-dispatches itself when no instance was obtained, so the
# hunt is continuous and does not depend on the cron schedule.
RUN_MINUTES = float(env("RUN_MINUTES", "330"))

TELEGRAM_BOT_TOKEN = env("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = env("TELEGRAM_CHAT_ID")

# No SDK-level retries anywhere: the SDK default would silently multiply
# calls on a 429, burning the same rate budget the hunt depends on. This
# script's own loop is the only retry.
NO_RETRY = oci.retry.NoneRetryStrategy()

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def send_telegram(text):
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        return
    try:
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            data=json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode(),
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=30).read()
        log("Telegram alert sent.")
    except urllib.error.HTTPError as exc:
        # Telegram's error body says why (bad token / chat not found / bot
        # blocked) and never contains the token itself.
        try:
            detail = json.loads(exc.read().decode()).get("description", "")
        except Exception:
            detail = ""
        log(f"Telegram alert failed: HTTP {exc.code} {detail}")
    except Exception as exc:  # never let alerting hide a created instance
        log(f"Telegram alert failed: {type(exc).__name__}")


def notify(subject, body):
    send_telegram(f"{subject}\n\n{body}")


# Run statistics for the start/finish/success Telegram alerts.
STATS = {"attempts": 0, "capacity": 0, "rate_limited": 0,
         "server_errors": 0, "network_errors": 0, "started": None,
         "interval": RETRY_INTERVAL, "interval_min": RETRY_INTERVAL,
         "interval_max": RETRY_INTERVAL}


def cairo_now():
    return datetime.now(timezone(timedelta(hours=2))).strftime("%Y-%m-%d %H:%M")


def summary_text(result):
    mins = (time.time() - STATS["started"]) / 60 if STATS["started"] else 0
    return (f"{result}\n"
            f"Attempts: {STATS['attempts']}\n"
            f"Out of capacity: {STATS['capacity']}\n"
            f"Rate limit (429): {STATS['rate_limited']}\n"
            f"Oracle server errors: {STATS['server_errors']}\n"
            f"Network errors: {STATS['network_errors']}\n"
            f"Interval: final {STATS['interval']:.0f}s "
            f"(min {STATS['interval_min']:.0f}s, max {STATS['interval_max']:.0f}s)\n"
            f"Duration: {mins:.0f} minutes\n"
            f"Time (Cairo): {cairo_now()}")


def is_capacity_error(err):
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME,
        retry_strategy=NO_RETRY,
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def find_existing_instance_checked(compute, attempts=1):
    """find_existing_instance that survives transient OCI errors.

    A 429/5xx/network error is treated as "unknown" (returns None) after
    `attempts` tries, instead of ending the whole run. Auth and other
    errors still raise, exactly as before.
    """
    for i in range(attempts):
        try:
            return find_existing_instance(compute)
        except oci.exceptions.ServiceError as err:
            if err.status != 429 and err.status < 500:
                raise
            log(f"Existing-instance check failed (HTTP {err.status} {err.code}) - treating as unknown.")
        except oci.exceptions.RequestException as err:
            log(f"Existing-instance check failed ({type(err).__name__}) - treating as unknown.")
        if i + 1 < attempts:
            time.sleep(10 * (i + 1))
    return None


def pick_availability_domains(identity):
    """Return every AD to rotate through (Frankfurt has three)."""
    configured = AVAILABILITY_DOMAINS or AVAILABILITY_DOMAIN
    if configured:
        ads = [name.strip() for name in configured.split(",") if name.strip()]
    else:
        ads = [ad.name for ad in identity.list_availability_domains(
            compartment_id=TENANCY, retry_strategy=NO_RETRY
        ).data]
    if not ads:
        fail("No availability domains found - check region / credentials.")
    for name in ads:
        mask(name)
    return ads


def ad_for_attempt(ads, attempt):
    """Attempt 1 -> first AD, attempt 2 -> second AD, then wrap around."""
    return ads[(attempt - 1) % len(ads)]


def pick_subnet(network):
    if SUBNET_OCID:
        return SUBNET_OCID
    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE",
        retry_strategy=NO_RETRY,
    ).data
    public = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
    # A public subnet is only reachable if its route table points at an internet gateway.
    usable = [s for s in public if has_internet_route(network, s.route_table_id)]
    if not usable:
        fail("No public subnet with an internet gateway found. In the OCI console: "
             "Networking > Virtual Cloud Networks > Start VCN Wizard > "
             "'Create VCN with Internet Connectivity'.")
    log(f"Internet-connected public subnet found ({len(usable)} available, using the first).")
    return usable[0].id


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(
            route_table_id, retry_strategy=NO_RETRY).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(r.network_entity_id and r.network_entity_id.startswith("ocid1.internetgateway")
               and r.destination == "0.0.0.0/0" for r in rules)


def pick_image(compute):
    if IMAGE_OCID:
        return IMAGE_OCID
    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
        retry_strategy=NO_RETRY,
    ).data
    preferred = [i for i in images if "minimal" not in i.display_name.lower()
                 and "gpu" not in i.display_name.lower()]
    chosen = (preferred or images or [None])[0]
    if chosen is None:
        fail(f"No image found for {OS_NAME} {OS_VERSION} on {SHAPE}. Set OCI_IMAGE_OCID.")
    log(f"Using image: {chosen.display_name}")  # public Oracle image name, not secret
    return chosen.id


def public_ip_of(compute, network, instance_id):
    # Best effort only: a transient failure here must never hide a created
    # instance - the success alert goes out with "check the console" instead.
    try:
        atts = compute.list_vnic_attachments(
            compartment_id=COMPARTMENT, instance_id=instance_id,
            retry_strategy=NO_RETRY,
        ).data
        for att in atts:
            if att.lifecycle_state == "ATTACHED":
                vnic = network.get_vnic(att.vnic_id, retry_strategy=NO_RETRY).data
                if vnic.public_ip:
                    return vnic.public_ip
    except (oci.exceptions.ServiceError, oci.exceptions.RequestException) as err:
        log(f"Public IP lookup failed ({type(err).__name__}) - continuing.")
    return None


def wait_until_running(compute, instance_id, timeout=600):
    # Never run past the job's remaining time: cap the wait so it ends by
    # start + RUN_MINUTES + 20 min, leaving room for the Telegram alert and
    # the workflow-disable step inside the 360-minute job timeout.
    if STATS["started"]:
        remaining = STATS["started"] + (RUN_MINUTES + 20) * 60 - time.time()
        timeout = max(30, min(timeout, remaining))
    end = time.time() + timeout
    state = None
    while time.time() < end:
        try:
            state = compute.get_instance(
                instance_id, retry_strategy=NO_RETRY).data.lifecycle_state
        except oci.exceptions.ServiceError as err:
            if err.status != 429 and err.status < 500:
                raise
            log(f"Instance state check failed (HTTP {err.status}) - retrying.")
        except oci.exceptions.RequestException as err:
            log(f"Instance state check failed ({type(err).__name__}) - retrying.")
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run():
    STATS["started"] = time.time()
    send_telegram(
        "🚀 Oracle hunt run started\n"
        f"Target: {SHAPE} 2 OCPU / 12 GB in {OCI_CONFIG['region']}\n"
        f"Max duration: {RUN_MINUTES:.0f} minutes, adaptive interval "
        f"starting {RETRY_INTERVAL:.0f}s (floor {MIN_INTERVAL:.0f}s, "
        f"ceiling {MAX_INTERVAL:.0f}s)\n"
        f"Time (Cairo): {cairo_now()}")
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    if find_existing_instance_checked(compute, attempts=3):
        log("Instance already exists. Nothing to do.")
        notify("ℹ️ Instance already exists",
               summary_text(f"An instance named {DISPLAY_NAME} already exists in "
                            f"{OCI_CONFIG['region']}, so hunting stopped. Check the OCI console for its IP."))
        set_github_output("done", "true")
        return

    ads = pick_availability_domains(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes} | rotating {len(ads)} AD(s)")

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0
    # Rotation index, advanced only by outcomes that actually probed an AD.
    # A 429 never reached the capacity pool, so it must not skip that AD.
    probe = 0
    force_existing_check = False
    limit_sizes = set()
    interval = min(MAX_INTERVAL, max(MIN_INTERVAL, RETRY_INTERVAL))

    def wait_period(cycle_started, period):
        """Sleep until cycle_started + period; False if that passes deadline."""
        remaining = cycle_started + period - time.monotonic()
        if remaining > 0:
            if time.time() + remaining > deadline:
                return False
            time.sleep(remaining)
        return True

    def finish_no_capacity():
        log(f"No capacity this run ({attempt} attempt(s)). Next scheduled run will retry.")
        send_telegram(summary_text("🏁 Run finished without catching an instance. The next queued run will keep hunting."))

    while True:
        if attempt and time.time() >= deadline:
            finish_no_capacity()
            return
        cycle_started = time.monotonic()
        attempt += 1
        STATS['attempts'] = attempt
        # A launch whose response was lost (network error / 5xx) may still
        # have created the instance; never create a second one. That check
        # is forced after such outcomes and otherwise runs only every
        # EXISTING_CHECK_EVERY attempts, to spare the shared rate budget.
        if attempt > 1 and (force_existing_check
                            or (attempt - 1) % EXISTING_CHECK_EVERY == 0):
            force_existing_check = False
            if find_existing_instance_checked(compute):
                log("Instance already exists. Nothing to do.")
                notify("OCI instance already exists",
                       f"An instance named {DISPLAY_NAME} already exists in "
                       f"{OCI_CONFIG['region']}. Check the OCI console for its IP.")
                set_github_output("done", "true")
                return
        ad = ad_for_attempt(ads, probe + 1)
        ocpus, mem = SHAPE_CONFIGS[probe % len(SHAPE_CONFIGS)]
        size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
        period = interval
        details = oci.core.models.LaunchInstanceDetails(
            compartment_id=COMPARTMENT,
            availability_domain=ad,
            display_name=DISPLAY_NAME,
            shape=SHAPE,
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                ocpus=ocpus, memory_in_gbs=mem
            ) if IS_FLEX else None,
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
            ),
            create_vnic_details=oci.core.models.CreateVnicDetails(
                subnet_id=subnet_id, assign_public_ip=True
            ),
            metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
        )
        try:
            inst = compute.launch_instance(
                details, opc_retry_token=str(uuid.uuid4()),
                retry_strategy=NO_RETRY,
            ).data
        except oci.exceptions.ServiceError as err:
            if is_capacity_error(err):
                STATS["capacity"] += 1
                # Accepted request: probe a little faster next time.
                interval = max(MIN_INTERVAL, interval * 0.99)
                period = interval
                log(f"#{attempt} {size} in {ad}: out of capacity "
                    f"[interval {interval:.1f}s]")
            elif err.status == 429:
                STATS["rate_limited"] += 1
                # The AD was never probed, so keep it for the next attempt
                # instead of skipping it in the rotation.
                interval = min(MAX_INTERVAL, interval * 1.4)
                period = max(45.0, interval)
                log(f"#{attempt} {size} in {ad}: rate limited (429) - "
                    f"backing off {period:.0f}s, same AD next "
                    f"[interval {interval:.1f}s]")
            elif err.status >= 500:
                STATS["server_errors"] += 1
                # Transient Oracle-side error (not a capacity message): retry, don't die.
                # Ambiguous outcome, so re-check for an existing instance first.
                force_existing_check = True
                log(f"#{attempt} {size} in {ad}: Oracle server error ({err.status}) - will retry")
            elif err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                # Quota partly used elsewhere? A smaller size may still fit.
                log(f"#{attempt} {size} in {ad}: service limit exceeded")
                limit_sizes.add((ocpus, mem))
                if len(limit_sizes) == len(SHAPE_CONFIGS):
                    notify(
                        "OCI sniper stopped: limit exceeded",
                        f"Every size was refused with a limit error:\n{err.message}\n\n"
                        "You probably already use your free A1 quota on another instance.",
                    )
                    set_github_output("done", "true")
                    return
            else:
                raise
            if err.status != 429:
                probe += 1
            STATS["interval"] = interval
            STATS["interval_min"] = min(STATS["interval_min"], interval)
            STATS["interval_max"] = max(STATS["interval_max"], interval)
            if not wait_period(cycle_started, period):
                finish_no_capacity()
                return
            continue
        except oci.exceptions.RequestException as err:
            # Network blip / timeout talking to OCI: retry instead of ending the run.
            # The existing-instance check at the top of the next attempt covers
            # the case where this launch actually went through.
            STATS["network_errors"] += 1
            force_existing_check = True
            probe += 1
            log(f"#{attempt} network error ({type(err).__name__}) - will retry")
            if not wait_period(cycle_started, period):
                finish_no_capacity()
                return
            continue

        mask(inst.id)
        log(f"Launch accepted with {size} in {ad}! Waiting for RUNNING...")
        state = wait_until_running(compute, inst.id)
        if state in ("TERMINATED", "TERMINATING"):
            log(f"Instance went to {state} (capacity reclaimed). Retrying.")
            probe += 1
            wait_period(cycle_started, interval)
            continue

        ip = public_ip_of(compute, network, inst.id)
        mask(ip)
        ip_text = ip or "(not assigned yet - check the console)"
        log(f"SUCCESS: instance is {state}. Details sent by Telegram (not logged).")
        notify(
            "🎉 Hunt succeeded! Instance created",
            f"Your Oracle Cloud instance is ready.\n\n"
            f"Name:      {DISPLAY_NAME}\n"
            f"Shape:     {SHAPE} ({size} RAM)\n"
            f"Region:    {OCI_CONFIG['region']}\n"
            f"State:     {state}\n"
            f"Public IP: {ip_text}\n"
            f"OCID:      {inst.id}\n\n"
            f"Connect:   ssh -i <your-private-key> ubuntu@{ip_text}\n"
            f"(Oracle Linux images use the user 'opc' instead of 'ubuntu'.)\n"
            f"The GitHub workflow will now disable itself.\n\n"
            + summary_text("Run summary:"),
        )
        set_github_output("done", "true")
        return


def main():
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        send_telegram(summary_text(f"❌ Run stopped with an Oracle error: HTTP {err.status} {err.code}"))
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        send_telegram(summary_text(f"❌ Run stopped with an error: {type(err).__name__}"))
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
