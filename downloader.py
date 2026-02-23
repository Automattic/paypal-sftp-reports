#!/usr/bin/env python3
"""
PayPal SFTP Revenue Share Report Downloader

Downloads RSR (Revenue Share Report) files from PayPal's SFTP server on a
monthly basis for the expenses@automattic.com account.

PayPal SFTP server details:
  - Host:      reports.paypal.com
  - Port:      22
  - Directory: /ppreports/outgoing
  - Files:     RSR-yyyymmdd.N.V.CSV  (generated ~15th of each month)
  - Retention: 45 days on server, 7 years in archive

Usage:
  python downloader.py                  # download current month's report
  python downloader.py --year 2025 --month 11   # download specific month
  python downloader.py --all            # download all available RSR files
"""

import argparse
import logging
import os
import re
import sys
from datetime import datetime, date
from pathlib import Path

import paramiko
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SFTP_HOST = os.getenv("PAYPAL_SFTP_HOST", "reports.paypal.com")
SFTP_PORT = int(os.getenv("PAYPAL_SFTP_PORT", "22"))
SFTP_USER = os.getenv("PAYPAL_SFTP_USER", "")          # PayPal SFTP username
SFTP_PASSWORD = os.getenv("PAYPAL_SFTP_PASSWORD", "")  # PayPal SFTP password
SFTP_KEY_PATH = os.getenv("PAYPAL_SFTP_KEY_PATH", "")  # optional: path to private key

SFTP_REMOTE_DIR = os.getenv("PAYPAL_SFTP_REMOTE_DIR", "/ppreports/outgoing")

OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "reports"))

# RSR filename pattern: RSR-yyyymmdd.N.V.CSV
RSR_PATTERN = re.compile(r"^RSR-(\d{4})(\d{2})(\d{2})\.\d+\.\d+\.CSV$", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(OUTPUT_DIR / "downloader.log" if OUTPUT_DIR.exists() else "downloader.log"),
    ],
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SFTP helpers
# ---------------------------------------------------------------------------

def _build_transport() -> paramiko.Transport:
    """Open and authenticate a paramiko Transport to PayPal's SFTP server."""
    if not SFTP_USER:
        raise ValueError("PAYPAL_SFTP_USER is not set. Check your .env file.")

    log.info("Connecting to %s:%s as %s", SFTP_HOST, SFTP_PORT, SFTP_USER)
    transport = paramiko.Transport((SFTP_HOST, SFTP_PORT))
    transport.connect()

    if SFTP_KEY_PATH:
        key_path = Path(SFTP_KEY_PATH).expanduser()
        # Try RSA first, then Ed25519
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
    """
    Return a list of dicts describing each RSR file in the remote directory.

    Each dict has keys: name, year, month, day, mtime, size.
    """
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

    Returns True if the file was downloaded, False if it was skipped
    (already present and same size).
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
# Main download logic
# ---------------------------------------------------------------------------

def download_reports(
    year: int | None = None,
    month: int | None = None,
    download_all: bool = False,
) -> list[Path]:
    """
    Connect to PayPal SFTP and download RSR report files.

    Args:
        year:         Filter to this year (ignored when download_all=True).
        month:        Filter to this month (ignored when download_all=True).
        download_all: Download every available RSR file.

    Returns:
        List of local paths to downloaded files.
    """
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Default: current month
    if not download_all and year is None and month is None:
        today = date.today()
        year, month = today.year, today.month

    transport = _build_transport()
    downloaded: list[Path] = []

    try:
        with paramiko.SFTPClient.from_transport(transport) as sftp:
            remote_files = list_remote_rsr_files(sftp)

            if not remote_files:
                log.warning("No RSR files found on the server.")
                return []

            for info in remote_files:
                if not download_all:
                    if info["year"] != year or info["month"] != month:
                        continue

                dest = OUTPUT_DIR / info["name"]
                if download_file(sftp, info["name"], dest):
                    downloaded.append(dest)
                else:
                    downloaded.append(dest)  # already present counts as available

    finally:
        transport.close()
        log.info("SFTP connection closed.")

    if not downloaded:
        period = f"{year}-{month:02d}" if not download_all else "all periods"
        log.warning("No RSR files matched for %s.", period)
    else:
        log.info("Done. %d file(s) available in %s.", len(downloaded), OUTPUT_DIR)

    return downloaded


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download PayPal Revenue Share Reports via SFTP.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Report year (default: current year).",
    )
    parser.add_argument(
        "--month",
        type=int,
        default=None,
        choices=range(1, 13),
        metavar="MONTH",
        help="Report month 1-12 (default: current month).",
    )
    parser.add_argument(
        "--all",
        dest="download_all",
        action="store_true",
        help="Download all available RSR files regardless of date.",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()

    # Validate: if one of year/month is given, require the other too (unless --all)
    if not args.download_all:
        if (args.year is None) != (args.month is None):
            print("Error: --year and --month must be used together.", file=sys.stderr)
            sys.exit(1)

    download_reports(
        year=args.year,
        month=args.month,
        download_all=args.download_all,
    )


if __name__ == "__main__":
    main()
