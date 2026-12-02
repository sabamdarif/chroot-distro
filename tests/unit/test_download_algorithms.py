import threading
import time

import pytest

from chroot_distro.constants import download_max_retries, download_rate_limit
from chroot_distro.progress import AggregateByteProgress
from chroot_distro.rate_limit import TokenBucket


class TestTokenBucket:
    """Test TokenBucket bandwidth limiter."""

    def test_unlimited_rate(self):
        # 0 or negative rate means unlimited
        bucket = TokenBucket(0)
        start = time.monotonic()
        # Should not sleep regardless of bytes consumed
        bucket.consume(100 * 1024 * 1024)
        duration = time.monotonic() - start
        assert duration < 0.1

    def test_rate_limiting_sleep(self):
        # Rate of 1000 bytes/sec
        bucket = TokenBucket(1000)
        # Force initial tokens to be 0
        bucket._tokens = 0.0
        bucket._last = time.monotonic()

        start = time.monotonic()
        # Consume 1000 bytes -> should take ~1 second to refill and allow
        bucket.consume(1000)
        duration = time.monotonic() - start
        assert duration >= 0.8  # should be around 1.0 second

    def test_suffix_parsing(self, monkeypatch):
        # No env -> 0 (unlimited)
        monkeypatch.delenv("CD_DOWNLOAD_RATE_LIMIT", raising=False)
        assert download_rate_limit() == 0

        # Empty/whitespace -> 0
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "   ")
        assert download_rate_limit() == 0

        # Simple integer
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "500")
        assert download_rate_limit() == 500

        # K suffix (KiB)
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "20K")
        assert download_rate_limit() == 20 * 1024

        # M suffix (MiB)
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "5M")
        assert download_rate_limit() == 5 * 1024 * 1024

        # G suffix (GiB)
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "1G")
        assert download_rate_limit() == 1024 * 1024 * 1024

        # Case insensitive
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "150k")
        assert download_rate_limit() == 150 * 1024

        # Invalid format -> fallback to 0
        monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "invalid")
        assert download_rate_limit() == 0


class TestConfigurableRetries:
    """Test CD_DOWNLOAD_MAX_RETRIES env parsing."""

    def test_retry_parsing(self, monkeypatch):
        # Default fallback
        monkeypatch.delenv("CD_DOWNLOAD_MAX_RETRIES", raising=False)
        assert download_max_retries() == 3

        # Custom value
        monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "5")
        assert download_max_retries() == 5

        # Invalid -> fallback
        monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "abc")
        assert download_max_retries() == 3

        # Underflow
        monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "-1")
        assert download_max_retries() == 0

        # Overflow
        monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "999")
        assert download_max_retries() == 20


class TestSpeedTracking:
    """Test AggregateByteProgress sliding-window speed tracking."""

    def test_speed_calculation(self):
        # Create progress tracker
        progress = AggregateByteProgress(1000, label="speed_test")

        # Fake the sample history: 100 bytes at time T, 600 bytes at time T+2
        now = time.monotonic()
        progress._samples.clear()
        progress._samples.append((now - 2.0, 100))
        progress._samples.append((now, 600))

        # Speed = (600 - 100) / 2.0 = 250 bytes/sec
        assert pytest.approx(progress.speed(), 0.1) == 250.0



def test_rate_wait_checks_cancellation():
    bucket = TokenBucket(1)
    abort = threading.Event()
    timer = threading.Timer(0.15, abort.set)
    timer.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            bucket.consume(1 << 18, abort_event=abort)
    finally:
        timer.join()
