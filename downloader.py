#!/usr/bin/env python3
"""
PayPal SFTP Revenue Share Report Downloader

Downloads RSR (Revenue Share Report) files from PayPal's SFTP server on a
monthly basis for the expenses@automattic.com account.

PayPal SFTP server details:
  - Host:      reports.paypal.com  (sandbox: reports.sandbox.paypal.com)
  - Port:      22
  - Directory: /ppreports/outgoing
  - Files:     RSR-yyyymmdd.N.V.CSV  (generated ~15th of each month)
  - Retention: 45 days on server, 7 years in archive

Usage:
  python downloader.py                         # download current month's report
  python downloader.py --year 2025 --month 11  # download specific month
  python downloader.py --all                   # download all available RSR files
"""

import argparse
import base64
import hashlib
import logging
import os
import re
import smtplib
import sys
from datetime import date
from email.message import EmailMessage
from pathlib import Path

import paramiko
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PAYPAL_SANDBOX = os.getenv("PAYPAL_SANDBOX", "").lower() in ("1", "true", "yes")
_DEFAULT_HOST = "reports.sandbox.paypal.com" if PAYPAL_SANDBOX else "reports.paypal.com"

SFTP_HOST = os.getenv("PAYPAL_SFTP_HOST", _DEFAULT_HOST)
SFTP_PORT = int(os.getenv("PAYPAL_SFTP_PORT", "22"))
SFTP_USER = os.getenv("PAYPAL_SFTP_USER", "")
SFTP_PASSWORD = os.getenv("PAYPAL_SFTP_PASSWORD", "")
SFTP_KEY_PATH = os.getenv("PAYPAL_SFTP_KEY_PATH", "")

# SHA256 fingerprint in OpenSSH format: "SHA256:base64..."
# Obtain by running: ssh-keyscan -p 22 reports.paypal.com | ssh-keygen -lf -
PAYPAL_SFTP_KNOWN_FINGERPRINT = os.getenv("PAYPAL_SFTP_KNOWN_FINGERPRINT", "")

SFTP_REMOTE_DIR = os.getenv("PAYPAL_SFTP_REMOTE_DIR", "/ppreports/outgoing")

OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "reports"))

# S3 – optional; upload is skipped when S3_BUCKET is not set
S3_BUCKET = os.getenv("S3_BUCKET", "")
S3_PREFIX = os.getenv("S3_PREFIX", "paypal-rsr")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")

# Email alerts – optional; skipped when ALERT_SMTP_HOST is not set
ALERT_SMTP_HOST = os.getenv("ALERT_SMTP_HOST", "")
ALERT_SMTP_PORT = int(os.getenv("ALERT_SMTP_PORT", "587"))
ALERT_SMTP_USER = os.getenv("ALERT_SMTP_USER", "")
ALERT_SMTP_PASSWORD = os.getenv("ALERT_SMTP_PASSWORD", "")
ALERT_FROM = os.getenv("ALERT_FROM", "")
ALERT_TO = os.getenv("ALERT_TO", "expenses@automattic.com")

# RSR filename pattern: RSR-yyyymmdd.N.V.CSV
RSR_PATTERN = re.compile(r"^RSR-(\d{4})(\d{2})(\d{2})\.\d+\.\d+\.CSV$", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(OUTPUT_DIR / "downloader.log"),
    ],
)
log = logging.getLogger(__name__)

if PAYPAL_SANDBOX:
    log.warning("SANDBOX MODE: connecting to %s", SFTP_HOST)


# ---------------------------------------------------------------------------
# Host key verification
# ---------------------------------------------------------------------------

def _fingerprint(server_key: paramiko.PKey) -> str:
    """Return the SHA256 fingerprint of a server key in OpenSSH format."""
    digest = hashlib.sha256(server_key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _verify_host_key(transport: paramiko.Transport) -> None:
    """
    Verify the server's host key fingerprint.

    If PAYPAL_SFTP_KNOWN_FINGERPRINT is set the connection is aborted on a
    mismatch (MITM protection).  If not set the fingerprint is logged as a
    WARNING so the operator can configure it.
    """
    server_key = transport.get_remote_server_key()
    fp = _fingerprint(server_key)

    if PAYPAL_SFTP_KNOWN_FINGERPRINT:
        if fp != PAYPAL_SFTP_KNOWN_FINGERPRINT:
            transport.close()
            raise ValueError(
                f"Host key fingerprint mismatch — possible MITM attack!\n"
                f"  Expected : {PAYPAL_SFTP_KNOWN_FINGERPRINT}\n"
                f"  Received : {fp}\n"
                "Aborting. If the server key legitimately changed, update "
                "PAYPAL_SFTP_KNOWN_FINGERPRINT in your .env / secrets."
            )
        log.info("Host key verified: %s", fp)
    else:
        log.warning(
            "PAYPAL_SFTP_KNOWN_FINGERPRINT is not set. "
            "Server presented fingerprint: %s  "
            "Set this value in .env to enable host key pinning.",
            fp,
        )


# ---------------------------------------------------------------------------
# SFTP helpers
# ---------------------------------------------------------------------------

def _build_transport() -> paramiko.Transport:
    """Open and authenticate a paramiko Transport to PayPal's SFTP server."""
    if not SFTP_USER:
        raise ValueError("PAYPAL_SFTP_USER is not set. Check your .env file.")

    log.info(
        "Connecting to %s:%s as %s%s",
        SFTP_HOST, SFTP_PORT, SFTP_USER,
        "  [SANDBOX]" if PAYPAL_SANDBOX else "",
    )

    transport = paramiko.Transport((SFTP_HOST, SFTP_PORT))
    transport.start_client()

    _verify_host_key(transport)

    if SFTP_KEY_PATH:
        key_path = Path(SFTP_KEY_PATH).expanduser()
        try:
            pkey = paramiko.RSAKey.from_private_key_file(str(key_path))
        except paramiko.SSHException:
            pkey = paramiko.Ed25519Key.from_private_key_file(str(key_path))
        transport.auth_publickey(SFTP_USER, pkey)
        log.info("Authenticated with private key: %s", key_path)
    elif SFTP_PASSWORD:
        transport.auth_password(SFTP_USER, SFTP_PASSWORD)
        log.info("Authenticated with password.")
    else:
        raise ValueError(
            "Neither PAYPAL_SFTP_PASSWORD nor PAYPAL_SFTP_KEY_PATH is set. "
            "Check your .env file."
        )

    return transport


def list_remote_rsr_files(sftp: paramiko.SFTPClient) -> list[dict]:
    """Return metadata for every RSR file found in the remote directory."""
    log.info("Listing remote directory: %s", SFTP_REMOTE_DIR)
    try:
        entries = sftp.listdir_attr(SFTP_REMOTE_DIR)
    except FileNotFoundError:
        log.error("Remote directory not found: %s", SFTP_REMOTE_DIR)
        return []

    files = []
    for entry in entries:
        m = RSR_PATTERN.match(entry.filename)
        if m:
            files.append(
                {
                    "name": entry.filename,
                    "year": int(m.group(1)),
                    "month": int(m.group(2)),
                    "day": int(m.group(3)),
                    "mtime": entry.st_mtime,
                    "size": entry.st_size,
                }
            )

    log.info("Found %d RSR file(s) in remote directory.", len(files))
    return files


def download_file(sftp: paramiko.SFTPClient, filename: str, dest_path: Path) -> bool:
    """
    Download a single file from the SFTP server.

    Returns True if the file was freshly downloaded, False if it was already
    present locally with the same size (skipped).
    """
    remote_path = f"{SFTP_REMOTE_DIR}/{filename}"

    if dest_path.exists():
        remote_attr = sftp.stat(remote_path)
        if dest_path.stat().st_size == remote_attr.st_size:
            log.info("Skipping (already downloaded, same size): %s", filename)
            return False
        log.warning("Re-downloading (size mismatch): %s", filename)

    log.info("Downloading %s -> %s", remote_path, dest_path)
    sftp.get(remote_path, str(dest_path))
    log.info("Downloaded %s (%.1f KB)", filename, dest_path.stat().st_size / 1024)
    return True


# ---------------------------------------------------------------------------
# S3 upload (optional)
# ---------------------------------------------------------------------------

def _upload_to_s3(local_path: Path, year: int, month: int) -> str:
    """Upload a downloaded report to S3. Returns the S3 URI."""
    import boto3  # lazy import; only needed when S3_BUCKET is configured

    s3_key = f"{S3_PREFIX}/{year}/{month:02d}/{local_path.name}"
    log.info("Uploading to s3://%s/%s", S3_BUCKET, s3_key)
    s3 = boto3.client("s3", region_name=AWS_REGION)
    s3.upload_file(
        str(local_path),
        S3_BUCKET,
        s3_key,
        ExtraArgs={"ServerSideEncryption": "AES256"},
    )
    uri = f"s3://{S3_BUCKET}/{s3_key}"
    log.info("Uploaded: %s", uri)
    return uri


# ---------------------------------------------------------------------------
# Email alerts (optional)
# ---------------------------------------------------------------------------

def _send_alert(subject: str, body: str) -> None:
    """Send an alert email via SMTP. No-op when ALERT_SMTP_HOST is not set."""
    if not ALERT_SMTP_HOST:
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = ALERT_FROM or ALERT_SMTP_USER
    msg["To"] = ALERT_TO
    msg.set_content(body)

    try:
        with smtplib.SMTP(ALERT_SMTP_HOST, ALERT_SMTP_PORT) as smtp:
            smtp.ehlo()
            smtp.starttls()
            if ALERT_SMTP_USER:
                smtp.login(ALERT_SMTP_USER, ALERT_SMTP_PASSWORD)
            smtp.send_message(msg)
        log.info("Alert sent to %s: %s", ALERT_TO, subject)
    except Exception as exc:  # noqa: BLE001
        log.error("Failed to send alert email: %s", exc)


# ---------------------------------------------------------------------------
# Main download logic
# ---------------------------------------------------------------------------

def download_reports(
    year: int | None = None,
    month: int | None = None,
    download_all: bool = False,
) -> list[Path]:
    """
    Connect to PayPal SFTP and download RSR report files.

    Returns the list of local paths for all files that are now available
    locally (newly downloaded + previously cached).
    """
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if not download_all and year is None and month is None:
        today = date.today()
        year, month = today.year, today.month

    transport = _build_transport()
    available: list[Path] = []
    newly_downloaded: list[Path] = []

    try:
        with paramiko.SFTPClient.from_transport(transport) as sftp:
            remote_files = list_remote_rsr_files(sftp)

            if not remote_files:
                msg = "No RSR files found on the PayPal SFTP server."
                log.warning(msg)
                _send_alert(
                    subject="PayPal RSR: no files found on SFTP server",
                    body=f"{msg}\n\nHost: {SFTP_HOST}\nDirectory: {SFTP_REMOTE_DIR}",
                )
                return []

            for info in remote_files:
                if not download_all and (
                    info["year"] != year or info["month"] != month
                ):
                    continue

                dest = OUTPUT_DIR / info["name"]
                was_new = download_file(sftp, info["name"], dest)
                available.append(dest)
                if was_new:
                    newly_downloaded.append(dest)
                    if S3_BUCKET:
                        _upload_to_s3(dest, info["year"], info["month"])

    finally:
        transport.close()
        log.info("SFTP connection closed.")

    if not available:
        period = f"{year}-{month:02d}" if not download_all else "all periods"
        msg = (
            f"No RSR files found for {period}.\n\n"
            "PayPal generates RSR files on the 15th of each month.\n"
            "If today is before the 15th the report may not yet be available."
        )
        log.warning(msg)
        _send_alert(subject=f"PayPal RSR: no report found for {period}", body=msg)
    else:
        log.info(
            "Done. %d file(s) available (%d newly downloaded) in %s.",
            len(available),
            len(newly_downloaded),
            OUTPUT_DIR,
        )

    return available


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download PayPal Revenue Share Reports via SFTP.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--year", type=int, default=None, help="Report year.")
    parser.add_argument(
        "--month",
        type=int,
        default=None,
        choices=range(1, 13),
        metavar="MONTH",
        help="Report month 1-12.",
    )
    parser.add_argument(
        "--all",
        dest="download_all",
        action="store_true",
        help="Download all available RSR files.",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()

    if not args.download_all and (args.year is None) != (args.month is None):
        print("Error: --year and --month must be used together.", file=sys.stderr)
        sys.exit(1)

    download_reports(year=args.year, month=args.month, download_all=args.download_all)


if __name__ == "__main__":
    main()
