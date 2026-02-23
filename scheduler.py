#!/usr/bin/env python3
"""
Monthly scheduler for the PayPal SFTP Revenue Share Report downloader.

Runs the downloader on the 16th of each month at 09:00 local time —
one day after PayPal publishes reports (15th, by noon PST).

Usage:
  python scheduler.py        # run the scheduler loop indefinitely

Alternatively, add the following line to crontab (`crontab -e`) instead
of running this script, so the OS handles scheduling:

  0 9 16 * * /usr/bin/python3 /path/to/downloader.py >> /path/to/reports/cron.log 2>&1

The scheduler.py approach is useful when cron is not available (e.g. containers).
"""

import logging
import sys
import time
from datetime import datetime

import schedule

from downloader import download_reports, OUTPUT_DIR

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(OUTPUT_DIR / "scheduler.log"),
    ],
)
log = logging.getLogger(__name__)


def run_monthly_download() -> None:
    """Job executed by the scheduler on the 16th of each month."""
    now = datetime.now()
    log.info("Scheduled run triggered: downloading RSR for %04d-%02d", now.year, now.month)
    try:
        files = download_reports(year=now.year, month=now.month)
        log.info("Scheduled run complete. Files: %s", [str(f) for f in files])
    except Exception as exc:  # noqa: BLE001
        log.error("Scheduled run failed: %s", exc, exc_info=True)


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Schedule: every month on the 16th at 09:00
    # `schedule` doesn't natively support "monthly", so we use a daily check.
    schedule.every().day.at("09:00").do(_maybe_run_on_16th)

    log.info(
        "Scheduler started. Will download RSR reports on the 16th of each month at 09:00."
    )

    while True:
        schedule.run_pending()
        time.sleep(60)  # check every minute


def _maybe_run_on_16th() -> None:
    """Only execute the download on the 16th of the month."""
    if datetime.now().day == 16:
        run_monthly_download()


if __name__ == "__main__":
    main()
