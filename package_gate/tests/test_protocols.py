from __future__ import annotations

import html
import json
import re

from conftest import (
    http_request,
    install_npm_package,
    install_pypi_project,
    make_gate,
    make_tar_gz,
    make_zip,
    service_for,
    sha256_hex,
)


def test_pypi_simple_translation_clean_fetch_and_cache_hit(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    sdist = make_tar_gz({"demo-1.0.0/PKG-INFO": b"Name: demo\n"})
    install_pypi_project(
        upstream,
        "demo",
        {
            "demo-1.0.0-py3-none-any.whl": wheel,
            "demo-1.0.0.tar.gz": sdist,
        },
    )
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        status, _, body = http_request(service.url + "/pypi/simple/")
        assert status == 200
        assert b"/pypi/simple/demo/" in body
        assert upstream.url.encode() not in body

        status, _, body = http_request(service.url + "/pypi/simple/demo/")
        assert status == 200
        text = body.decode("utf-8")
        assert "/pypi/files/" in text
        assert upstream.url not in text
        links = [html.unescape(item) for item in re.findall(r'href="([^"]+)"', text)]
        wheel_link = next(link for link in links if "demo-1.0.0-py3-none-any.whl" in link)
        assert wheel_link.startswith(service.url + "/pypi/files/")

        status, headers, first_body = http_request(wheel_link)
        assert status == 200
        assert first_body == wheel
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        assert headers["X-Guardian-Package-Cached"] == "false"
        expected_digest = sha256_hex(wheel)
        assert headers["X-Guardian-Package-Digest"] == f"sha256:{expected_digest}"
        assert headers["X-Guardian-Package-Automatic-Substitution"] == "false"
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 1

        status, headers, second_body = http_request(wheel_link)
        assert status == 200
        assert second_body == wheel
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 1

        object_path = gate.cache.object_path(expected_digest)
        assert object_path.is_file()
        assert object_path.read_bytes() == wheel
        inventory = gate.storage.list_inventory("default")
        assert inventory == [
            {
                **inventory[0],
                "ecosystem": "pypi",
                "name": "demo",
                "version": "1.0.0",
                "artifact_digest": expected_digest,
                "status": "checked",
            }
        ]
        events = gate.storage.list_events("default")
        assert len(events) == 2
        assert events[0]["action"] == "package.download"
        assert events[0]["data"]["cached"] is False
        assert events[1]["data"]["cached"] is True
        assert events[0]["prev_hash"] == "0" * 64
        assert events[1]["prev_hash"] == events[0]["hash"]
    finally:
        service.stop()
        gate.close()


def test_npm_metadata_translation_tarball_and_cache_hit(tmp_path, upstream):
    tarball = make_tar_gz({"package/index.js": b"module.exports = 42;\n"})
    metadata_path, tarball_paths = install_npm_package(
        upstream, "demo", {"1.0.0": tarball}
    )
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        status, _, body = http_request(service.url + "/npm/demo")
        assert status == 200
        metadata = json.loads(body)
        dist = metadata["versions"]["1.0.0"]["dist"]
        assert dist["tarball"].startswith(service.url + "/npm/demo/-/demo-1.0.0.tgz?token=")
        assert upstream.url not in dist["tarball"]
        assert dist["integrity"].startswith("sha512-")
        assert len(dist["shasum"]) == 40
        assert upstream.count(metadata_path) == 1

        status, headers, first = http_request(dist["tarball"])
        assert status == 200
        assert first == tarball
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        assert headers["X-Guardian-Package-Cached"] == "false"
        assert headers["X-Guardian-Package-Digest"] == f"sha256:{sha256_hex(tarball)}"
        assert upstream.count(tarball_paths["1.0.0"]) == 1

        status, headers, second = http_request(dist["tarball"])
        assert status == 200
        assert second == tarball
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert upstream.count(tarball_paths["1.0.0"]) == 1

        inventory = gate.storage.list_inventory("default")
        assert len(inventory) == 1
        assert inventory[0]["ecosystem"] == "npm"
        assert inventory[0]["name"] == "demo"
        assert inventory[0]["version"] == "1.0.0"
        assert inventory[0]["artifact_digest"] == sha256_hex(tarball)
        assert inventory[0]["status"] == "checked"
    finally:
        service.stop()
        gate.close()


def test_npm_scoped_package_metadata_and_tarball(tmp_path, upstream):
    tarball = make_tar_gz({"package/index.js": b"export default 7;\n"})
    install_npm_package(upstream, "@scope/tool", {"2.1.0": tarball})
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        status, _, body = http_request(service.url + "/npm/@scope%2Ftool")
        assert status == 200
        metadata = json.loads(body)
        tarball_url = metadata["versions"]["2.1.0"]["dist"]["tarball"]
        assert "/npm/@scope%2Ftool/-/tool-2.1.0.tgz?token=" in tarball_url
        status, headers, served = http_request(tarball_url)
        assert status == 200
        assert served == tarball
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        item = gate.storage.get_inventory_item("default", "npm", "@scope/tool")
        assert item["version"] == "2.1.0"
        assert item["status"] == "checked"
    finally:
        service.stop()
        gate.close()
