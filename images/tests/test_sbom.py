from __future__ import annotations

import copy
import hashlib
import json

from conftest import BASE_IMAGE, make_recipe
from guardian_images.recipe import parse_recipe
from guardian_images.sbom import (
    generate_sbom,
    generate_sbom_bytes,
    sbom_digest,
    sbom_sha256,
    serialize_sbom,
)


def test_sbom_is_deterministic_and_contains_required_metadata():
    recipe = parse_recipe(make_recipe())
    first = generate_sbom(recipe)
    second = generate_sbom(parse_recipe(make_recipe()))
    assert first == second
    assert serialize_sbom(first) == serialize_sbom(second)
    assert sbom_digest(first) == sbom_digest(second)
    assert sbom_sha256(first) == hashlib.sha256(serialize_sbom(first)).hexdigest()

    assert first['bomFormat'] == 'CycloneDX'
    assert first['metadata']['component']['name'] == 'starter@mvp-1'
    properties = {item['name']: item['value'] for item in first['metadata']['properties']}
    assert properties['guardian:profile'] == 'starter'
    assert properties['guardian:image-version'] == 'mvp-1'
    assert properties['guardian:base-image-digest'] == BASE_IMAGE
    assert properties['guardian:requires-vm'] == 'false'

    components = first['components']
    assert components[0]['type'] == 'operating-system'
    assert components[0]['version'] == BASE_IMAGE
    names = [(item['type'], item['name']) for item in components[1:]]
    # Stable ordering: application tools before libraries after the OS base entry.
    assert names == [
        ('application', 'browser'),
        ('application', 'editor'),
        ('application', 'python'),
        ('application', 'terminal'),
        ('library', 'curl'),
        ('library', 'python3'),
    ]
    curl = next(item for item in components if item['name'] == 'curl')
    assert curl['version'] == '8.5.0-1'
    assert curl['hashes'] == [{'alg': 'SHA-256', 'content': 'b' * 64}]
    assert first['dependencies'][0]['ref'] == 'guardian-workspace-image:starter@mvp-1'


def test_sbom_bytes_and_digest_match_file_content():
    recipe = parse_recipe(make_recipe())
    sbom, data, digest = generate_sbom_bytes(recipe)
    assert json.loads(data) == sbom
    assert digest == 'sha256:' + hashlib.sha256(data).hexdigest()
    assert digest == sbom_digest(sbom)
    assert data == serialize_sbom(generate_sbom(parse_recipe(make_recipe())))


def test_sbom_digest_changes_with_packages_tools_or_base_digest():
    base = sbom_digest(generate_sbom(parse_recipe(make_recipe())))

    changed_package = make_recipe()
    changed_package['packages'][0]['sha256'] = 'c' * 64
    assert sbom_digest(generate_sbom(parse_recipe(changed_package))) != base

    changed_tool = make_recipe(tools=['browser', 'editor'])
    assert sbom_digest(generate_sbom(parse_recipe(changed_tool))) != base

    changed_base = make_recipe(base_image='sha256:' + 'f' * 64)
    assert sbom_digest(generate_sbom(parse_recipe(changed_base))) != base

    reordered = copy.deepcopy(make_recipe())
    reordered['packages'] = list(reversed(reordered['packages']))
    reordered['tools'] = list(reversed(reordered['tools']))
    assert sbom_digest(generate_sbom(parse_recipe(reordered))) == base


def test_vm_only_recipe_sbom_declares_vm_flags():
    recipe = parse_recipe(make_recipe(
        profile='security-lab',
        version='lab-1',
        requires_vm=True,
        vm_only=True,
        runtime='kvm-vm',
    ))
    sbom = generate_sbom(recipe)
    properties = {item['name']: item['value'] for item in sbom['metadata']['properties']}
    assert properties['guardian:requires-vm'] == 'true'
    assert properties['guardian:vm-only'] == 'true'
    assert properties['guardian:profile'] == 'security-lab'
