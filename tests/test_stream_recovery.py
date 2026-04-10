"""
Tests for stream processor lock-based restart protection.
"""

import os
import tempfile

from spark_streaming.stream_processor import acquire_single_instance_lock


def test_single_instance_lock_blocks_second_acquire():
    with tempfile.TemporaryDirectory() as temp_dir:
        lock_path = os.path.join(temp_dir, "processor.lock")
        first = acquire_single_instance_lock(lock_path)
        assert first is not None

        second = acquire_single_instance_lock(lock_path)
        assert second is None

        try:
            import fcntl
            fcntl.flock(first.fileno(), fcntl.LOCK_UN)
        finally:
            first.close()

        third = acquire_single_instance_lock(lock_path)
        assert third is not None
        try:
            import fcntl
            fcntl.flock(third.fileno(), fcntl.LOCK_UN)
        finally:
            third.close()
