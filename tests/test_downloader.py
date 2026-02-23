"""
Tests for downloader.py

All network calls (paramiko, boto3, smtplib) are mocked so the suite runs
without any real credentials or connectivity.
"""
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

import downloader as dl


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class FakeAttr:
    """Minimal stand-in for paramiko.SFTPAttributes."""

    def __init__(self, filename: str, size: int = 5000, mtime: float = 0.0):
        self.filename = filename
        self.st_size = size
        self.st_mtime = mtime


def _make_sftp(files: list[FakeAttr]) -> MagicMock:
    sftp = MagicMock()
    sftp.listdir_attr.return_value = files
    return sftp


# ---------------------------------------------------------------------------
# RSR_PATTERN
# ---------------------------------------------------------------------------

class TestRSRPattern:
    def test_matches_standard_filename(self):
        assert dl.RSR_PATTERN.match("RSR-20251115.1.1.CSV")

    def test_matches_multi_digit_sequence(self):
        assert dl.RSR_PATTERN.match("RSR-20251115.12.3.CSV")

    def test_matches_case_insensitive_extension(self):
        assert dl.RSR_PATTERN.match("RSR-20251115.1.1.csv")

    def test_rejects_settlement_report(self):
        assert dl.RSR_PATTERN.match("STL-20251115.1.1.CSV") is None

    def test_rejects_transaction_report(self):
        assert dl.RSR_PATTERN.match("TRR-20251115.1.1.CSV") is None

    def test_rejects_short_date(self):
        assert dl.RSR_PATTERN.match("RSR-2025115.1.1.CSV") is None

    def test_rejects_missing_sequence(self):
        assert dl.RSR_PATTERN.match("RSR-20251115.CSV") is None

    def test_extracts_year_month_day(self):
        m = dl.RSR_PATTERN.match("RSR-20251115.2.3.CSV")
        assert m.group(1) == "2025"
        assert m.group(2) == "11"
        assert m.group(3) == "15"


# ---------------------------------------------------------------------------
# _fingerprint
# ---------------------------------------------------------------------------

class TestFingerprint:
    def test_produces_sha256_prefix(self):
        key = MagicMock()
        key.asbytes.return_value = b"test-key-bytes"
        assert dl._fingerprint(key).startswith("SHA256:")

    def test_deterministic(self):
        key = MagicMock()
        key.asbytes.return_value = b"stable-key"
        assert dl._fingerprint(key) == dl._fingerprint(key)

    def test_different_keys_differ(self):
        key_a, key_b = MagicMock(), MagicMock()
        key_a.asbytes.return_value = b"key-a"
        key_b.asbytes.return_value = b"key-b"
        assert dl._fingerprint(key_a) != dl._fingerprint(key_b)


# ---------------------------------------------------------------------------
# _verify_host_key
# ---------------------------------------------------------------------------

class TestVerifyHostKey:
    def _make_transport(self, key_bytes: bytes) -> tuple[MagicMock, str]:
        key = MagicMock()
        key.asbytes.return_value = key_bytes
        transport = MagicMock()
        transport.get_remote_server_key.return_value = key
        return transport, dl._fingerprint(key)

    def test_accepts_correct_fingerprint(self, monkeypatch):
        transport, fp = self._make_transport(b"real-paypal-key")
        monkeypatch.setattr(dl, "PAYPAL_SFTP_KNOWN_FINGERPRINT", fp)
        dl._verify_host_key(transport)  # should not raise
        transport.close.assert_not_called()

    def test_rejects_wrong_fingerprint(self, monkeypatch):
        transport, _ = self._make_transport(b"real-paypal-key")
        monkeypatch.setattr(dl, "PAYPAL_SFTP_KNOWN_FINGERPRINT", "SHA256:WRONGVALUE")
        with pytest.raises(ValueError, match="mismatch"):
            dl._verify_host_key(transport)
        transport.close.assert_called_once()

    def test_warns_when_not_configured(self, monkeypatch, caplog):
        import logging

        transport, _ = self._make_transport(b"some-key")
        monkeypatch.setattr(dl, "PAYPAL_SFTP_KNOWN_FINGERPRINT", "")
        with caplog.at_level(logging.WARNING, logger="downloader"):
            dl._verify_host_key(transport)
        assert "PAYPAL_SFTP_KNOWN_FINGERPRINT is not set" in caplog.text


# ---------------------------------------------------------------------------
# list_remote_rsr_files
# ---------------------------------------------------------------------------

class TestListRemoteRsrFiles:
    def test_filters_to_rsr_files_only(self):
        sftp = _make_sftp(
            [
                FakeAttr("RSR-20251115.1.1.CSV", size=5000),
                FakeAttr("STL-20251115.1.1.CSV", size=2000),
                FakeAttr("RSR-20251215.1.1.CSV", size=5100),
                FakeAttr("README.txt", size=100),
            ]
        )
        result = dl.list_remote_rsr_files(sftp)
        assert [r["name"] for r in result] == [
            "RSR-20251115.1.1.CSV",
            "RSR-20251215.1.1.CSV",
        ]

    def test_returns_empty_list_on_missing_directory(self):
        sftp = MagicMock()
        sftp.listdir_attr.side_effect = FileNotFoundError
        assert dl.list_remote_rsr_files(sftp) == []

    def test_extracts_correct_metadata(self):
        sftp = _make_sftp([FakeAttr("RSR-20251115.2.3.CSV", size=9876, mtime=1.0)])
        result = dl.list_remote_rsr_files(sftp)
        assert result[0] == {
            "name": "RSR-20251115.2.3.CSV",
            "year": 2025,
            "month": 11,
            "day": 15,
            "size": 9876,
            "mtime": 1.0,
        }

    def test_returns_empty_list_when_no_rsr_files(self):
        sftp = _make_sftp([FakeAttr("STL-20251115.1.1.CSV")])
        assert dl.list_remote_rsr_files(sftp) == []


# ---------------------------------------------------------------------------
# download_file
# ---------------------------------------------------------------------------

class TestDownloadFile:
    def test_downloads_new_file(self, tmp_path):
        sftp = MagicMock()
        dest = tmp_path / "RSR-20251115.1.1.CSV"

        def fake_get(remote, local):
            Path(local).write_bytes(b"x" * 5000)

        sftp.get.side_effect = fake_get
        assert dl.download_file(sftp, "RSR-20251115.1.1.CSV", dest) is True
        sftp.get.assert_called_once()

    def test_skips_when_same_size(self, tmp_path):
        dest = tmp_path / "RSR-20251115.1.1.CSV"
        dest.write_bytes(b"x" * 5000)

        sftp = MagicMock()
        sftp.stat.return_value = MagicMock(st_size=5000)

        assert dl.download_file(sftp, "RSR-20251115.1.1.CSV", dest) is False
        sftp.get.assert_not_called()

    def test_redownloads_on_size_mismatch(self, tmp_path):
        dest = tmp_path / "RSR-20251115.1.1.CSV"
        dest.write_bytes(b"x" * 100)  # stale / truncated

        sftp = MagicMock()
        sftp.stat.return_value = MagicMock(st_size=5000)

        def fake_get(remote, local):
            Path(local).write_bytes(b"x" * 5000)

        sftp.get.side_effect = fake_get
        assert dl.download_file(sftp, "RSR-20251115.1.1.CSV", dest) is True
        sftp.get.assert_called_once()


# ---------------------------------------------------------------------------
# _upload_to_s3
# ---------------------------------------------------------------------------

class TestUploadToS3:
    def test_uploads_to_correct_s3_key(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "S3_BUCKET", "my-bucket")
        monkeypatch.setattr(dl, "S3_PREFIX", "paypal-rsr")
        monkeypatch.setattr(dl, "AWS_REGION", "us-east-1")

        report = tmp_path / "RSR-20251115.1.1.CSV"
        report.write_bytes(b"data")

        mock_s3 = MagicMock()
        with patch("boto3.client", return_value=mock_s3):
            uri = dl._upload_to_s3(report, year=2025, month=11)

        assert uri == "s3://my-bucket/paypal-rsr/2025/11/RSR-20251115.1.1.CSV"
        mock_s3.upload_file.assert_called_once_with(
            str(report),
            "my-bucket",
            "paypal-rsr/2025/11/RSR-20251115.1.1.CSV",
            ExtraArgs={"ServerSideEncryption": "AES256"},
        )

    def test_zero_pads_single_digit_month(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "S3_BUCKET", "my-bucket")
        monkeypatch.setattr(dl, "S3_PREFIX", "paypal-rsr")
        monkeypatch.setattr(dl, "AWS_REGION", "us-east-1")

        report = tmp_path / "RSR-20250115.1.1.CSV"
        report.write_bytes(b"data")

        mock_s3 = MagicMock()
        with patch("boto3.client", return_value=mock_s3):
            uri = dl._upload_to_s3(report, year=2025, month=1)

        assert "/2025/01/" in uri


# ---------------------------------------------------------------------------
# _send_alert
# ---------------------------------------------------------------------------

class TestSendAlert:
    def test_sends_email_when_configured(self, monkeypatch):
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "smtp.example.com")
        monkeypatch.setattr(dl, "ALERT_SMTP_PORT", 587)
        monkeypatch.setattr(dl, "ALERT_SMTP_USER", "sender@example.com")
        monkeypatch.setattr(dl, "ALERT_SMTP_PASSWORD", "secret")
        monkeypatch.setattr(dl, "ALERT_FROM", "alerts@example.com")
        monkeypatch.setattr(dl, "ALERT_TO", "expenses@automattic.com")

        mock_smtp = MagicMock()
        mock_smtp.__enter__ = MagicMock(return_value=mock_smtp)
        mock_smtp.__exit__ = MagicMock(return_value=False)

        with patch("smtplib.SMTP", return_value=mock_smtp):
            dl._send_alert("Test subject", "Test body")

        mock_smtp.starttls.assert_called_once()
        mock_smtp.login.assert_called_once_with("sender@example.com", "secret")
        mock_smtp.send_message.assert_called_once()

    def test_noop_when_smtp_host_not_set(self, monkeypatch):
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "")
        with patch("smtplib.SMTP") as mock_smtp_cls:
            dl._send_alert("Subject", "Body")
        mock_smtp_cls.assert_not_called()

    def test_logs_error_on_smtp_failure(self, monkeypatch, caplog):
        import logging

        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "bad-host.example.com")
        monkeypatch.setattr(dl, "ALERT_SMTP_PORT", 587)
        monkeypatch.setattr(dl, "ALERT_SMTP_USER", "")

        mock_smtp = MagicMock()
        mock_smtp.__enter__ = MagicMock(side_effect=ConnectionRefusedError("refused"))
        mock_smtp.__exit__ = MagicMock(return_value=False)

        with patch("smtplib.SMTP", return_value=mock_smtp):
            with caplog.at_level(logging.ERROR, logger="downloader"):
                dl._send_alert("Subject", "Body")  # must not raise

        assert "Failed to send alert email" in caplog.text


# ---------------------------------------------------------------------------
# download_reports (integration-style with mocked SFTP transport)
# ---------------------------------------------------------------------------

class TestDownloadReports:
    def _mock_transport_and_sftp(self, remote_files: list[FakeAttr]):
        """Return (mock_transport_cls, mock_sftp) wired together."""
        mock_sftp = MagicMock()
        mock_sftp.__enter__ = MagicMock(return_value=mock_sftp)
        mock_sftp.__exit__ = MagicMock(return_value=False)
        mock_sftp.listdir_attr.return_value = remote_files

        mock_transport = MagicMock()

        return mock_transport, mock_sftp

    def test_downloads_file_for_current_month(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(dl, "S3_BUCKET", "")
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "")
        monkeypatch.setattr(dl, "SFTP_USER", "testuser")

        transport, sftp = self._mock_transport_and_sftp(
            [FakeAttr("RSR-20260215.1.1.CSV", size=1000)]
        )

        def fake_get(remote, local):
            Path(local).write_bytes(b"x" * 1000)

        sftp.stat.return_value = MagicMock(st_size=1000)
        sftp.get.side_effect = fake_get

        with patch("downloader._build_transport", return_value=transport), \
             patch("paramiko.SFTPClient.from_transport", return_value=sftp):
            result = dl.download_reports(year=2026, month=2)

        assert len(result) == 1
        assert result[0].name == "RSR-20260215.1.1.CSV"

    def test_skips_files_from_other_months(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(dl, "S3_BUCKET", "")
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "")
        monkeypatch.setattr(dl, "SFTP_USER", "testuser")

        transport, sftp = self._mock_transport_and_sftp(
            [
                FakeAttr("RSR-20260115.1.1.CSV"),  # January — should be skipped
                FakeAttr("RSR-20260215.1.1.CSV"),  # February — target
            ]
        )

        def fake_get(remote, local):
            Path(local).write_bytes(b"data")

        sftp.get.side_effect = fake_get

        with patch("downloader._build_transport", return_value=transport), \
             patch("paramiko.SFTPClient.from_transport", return_value=sftp):
            result = dl.download_reports(year=2026, month=2)

        assert len(result) == 1
        assert result[0].name == "RSR-20260215.1.1.CSV"

    def test_sends_alert_when_no_files_found(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(dl, "S3_BUCKET", "")
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "smtp.example.com")
        monkeypatch.setattr(dl, "SFTP_USER", "testuser")

        transport, sftp = self._mock_transport_and_sftp([])  # no files

        with patch("downloader._build_transport", return_value=transport), \
             patch("paramiko.SFTPClient.from_transport", return_value=sftp), \
             patch("downloader._send_alert") as mock_alert:
            result = dl.download_reports(year=2026, month=2)

        assert result == []
        mock_alert.assert_called_once()
        subject = mock_alert.call_args.kwargs.get("subject") or mock_alert.call_args[0][0]
        assert "no files found" in subject.lower()

    def test_uploads_to_s3_after_download(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(dl, "S3_BUCKET", "my-bucket")
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "")
        monkeypatch.setattr(dl, "SFTP_USER", "testuser")

        transport, sftp = self._mock_transport_and_sftp(
            [FakeAttr("RSR-20260215.1.1.CSV", size=500)]
        )

        def fake_get(remote, local):
            Path(local).write_bytes(b"x" * 500)

        sftp.get.side_effect = fake_get

        with patch("downloader._build_transport", return_value=transport), \
             patch("paramiko.SFTPClient.from_transport", return_value=sftp), \
             patch("downloader._upload_to_s3") as mock_upload:
            dl.download_reports(year=2026, month=2)

        mock_upload.assert_called_once()
        # _upload_to_s3(dest, year, month) — positional args
        _, year_arg, month_arg = mock_upload.call_args.args
        assert year_arg == 2026
        assert month_arg == 2

    def test_download_all_ignores_month_filter(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dl, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(dl, "S3_BUCKET", "")
        monkeypatch.setattr(dl, "ALERT_SMTP_HOST", "")
        monkeypatch.setattr(dl, "SFTP_USER", "testuser")

        transport, sftp = self._mock_transport_and_sftp(
            [
                FakeAttr("RSR-20251115.1.1.CSV"),
                FakeAttr("RSR-20251215.1.1.CSV"),
                FakeAttr("RSR-20260115.1.1.CSV"),
            ]
        )

        def fake_get(remote, local):
            Path(local).write_bytes(b"data")

        sftp.get.side_effect = fake_get

        with patch("downloader._build_transport", return_value=transport), \
             patch("paramiko.SFTPClient.from_transport", return_value=sftp):
            result = dl.download_reports(download_all=True)

        assert len(result) == 3
