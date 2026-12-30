import base64
import os
import sys

import pytest

for name in ("sqlalchemy", "duckdb_engine", "tqdm", "requests", "colorlog"):
    pytest.importorskip(name)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from helper import request_body  # noqa: E402


def test_data_is_sent_as_it_is():
    assert request_body({"data": "a=1"}) == "a=1"
    assert request_body({"data": ""}) == ""
    assert request_body({"data": "a=1", "data_b64": ""}) == "a=1"


def test_data_b64_is_sent_as_bytes():
    raw = bytes(range(256))
    assert request_body({"data": "", "data_b64": base64.b64encode(raw).decode()}) == raw
