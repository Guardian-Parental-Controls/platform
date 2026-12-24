import json
import os
import stat
import tempfile
from pathlib import Path

import pytest

from guardian_viewer.config import ViewerConfig, load_supervisor_token


@pytest.fixture
def token_file(tmp_path):
    path = tmp_path / 'supervisor-token'
    path.write_text('gws_sup_testtoken\n', encoding='utf-8')
    os.chmod(path, 0o600)
    return path


@pytest.fixture
def config(token_file):
    return ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
        port=0,
    )
