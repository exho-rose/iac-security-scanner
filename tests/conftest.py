import sys
from pathlib import Path

import pytest

# Make the package importable when running `pytest` from the repo root
# without an editable install.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iac_scanner.parser import parse_text  # noqa: E402


@pytest.fixture
def scan():
    """Parse an inline HCL string into a ScanContext, for use in check tests."""

    def _scan(tf_source: str, file_path: str = "test.tf"):
        return parse_text(tf_source, file_path=file_path)

    return _scan


def ids(findings):
    """Helper: set of check_ids present in a findings list."""
    return {f.check_id for f in findings}
