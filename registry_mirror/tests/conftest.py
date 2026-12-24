from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

import pytest

from fakes import (
    CLIENT_TOKEN_A,
    FakeRegistryServer,
    base_config,
    generate_keypair,
    serving,
    trusted_key_entry,
)
from guardian_registry_mirror.config import MirrorConfig
from guardian_registry_mirror.mirror import RegistryMirror
from guardian_registry_mirror.server import MirrorService


class Keys:
    def __init__(self) -> None:
        self.private, self.public = generate_keypair()
        self.key_id = "builder-1"
        self.entries = [trusted_key_entry(self.key_id, self.public)]


@dataclass
class Env:
    mirror: RegistryMirror
    service: MirrorService
    url: str
    config: MirrorConfig
    registry_server: FakeRegistryServer

    @property
    def fake(self):
        return self.registry_server.fake


@pytest.fixture
def keys() -> Keys:
    return Keys()


@pytest.fixture
def registry():
    server = FakeRegistryServer().start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def harness(tmp_path, registry, keys):
    @contextmanager
    def _harness(**overrides: Any) -> Iterator[Env]:
        config = base_config(tmp_path, registry.url, keys.public, **overrides)
        mirror = RegistryMirror(config)
        with serving(mirror) as service:
            yield Env(
                mirror=mirror,
                service=service,
                url=service.url,
                config=config,
                registry_server=registry,
            )

    return _harness


@pytest.fixture
def image(registry, keys):
    return registry.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
