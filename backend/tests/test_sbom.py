"""
Packages read from a CycloneDX or SPDX bill of materials, by the
package URL each component or package names.
"""

import json

import pytest

from app.core.findings.formats.sbom import package_of_purl, packages_of_sbom


@pytest.mark.parametrize('purl, expected', [
    ('pkg:npm/lodash@4.17.21', 'pkg:npm/lodash@4.17.21'),
    ('pkg:npm/%40angular/core@13.0.0', 'pkg:npm/%40angular/core@13.0.0'),
    ('pkg:pypi/requests@2.31.0', 'pkg:pypi/requests@2.31.0'),
    ('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pkg:maven/org.apache.logging.log4j%3Alog4j-core@2.14.1'),
    ('pkg:golang/github.com/gin-gonic/gin@v1.9.0', 'pkg:golang/github.com/gin-gonic/gin@v1.9.0'),
    ('pkg:gem/nokogiri@1.13.0', 'pkg:gem/nokogiri@1.13.0'),
    ('pkg:nuget/Newtonsoft.Json@13.0.1', 'pkg:nuget/Newtonsoft.Json@13.0.1'),
    ('pkg:cargo/serde@1.0.0', 'pkg:cargo/serde@1.0.0'),
    ('pkg:composer/symfony/console@6.0.0', 'pkg:composer/symfony/console@6.0.0'),
    ('PKG:NPM/lodash@4.17.21', 'pkg:npm/lodash@4.17.21'),
    ('pkg:npm/lodash@4.17.21?os=linux#sub/path', 'pkg:npm/lodash@4.17.21'),
])
def test_a_purl_becomes_a_package(purl: str, expected: str) -> None:
    package = package_of_purl(purl)

    assert package is not None
    assert package.purl == expected


@pytest.mark.parametrize('purl', [
    'pkg:deb/debian/curl@7.68.0-1',
    'pkg:docker/library/nginx@1.25',
    'pkg:npm/lodash',
    'not-a-purl',
    '',
])
def test_an_unmatched_purl_is_skipped(purl: str) -> None:
    assert package_of_purl(purl) is None


def test_a_cyclonedx_bom_is_read() -> None:
    document = {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5',
        'components': [
            {'type': 'library', 'name': 'lodash', 'version': '4.17.21', 'purl': 'pkg:npm/lodash@4.17.21'},
            {'type': 'library', 'name': 'left-pad'},  # no purl: not matched to an ecosystem
            {'type': 'library', 'purl': 'pkg:deb/debian/curl@7.68.0'},  # not an ecosystem Phantom reads
        ],
    }

    assert [package.purl for package in packages_of_sbom(json.dumps(document))] == ['pkg:npm/lodash@4.17.21']


def test_an_spdx_document_is_read() -> None:
    document = {
        'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT',
        'packages': [
            {
                'name': 'requests', 'versionInfo': '2.31.0', 'SPDXID': 'SPDXRef-Package-requests',
                'externalRefs': [{'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl', 'referenceLocator': 'pkg:pypi/requests@2.31.0'}],
            },
            {'name': 'own-code', 'versionInfo': 'NOASSERTION', 'SPDXID': 'SPDXRef-Package-own'},  # no external purl
        ],
    }

    assert [package.purl for package in packages_of_sbom(json.dumps(document))] == ['pkg:pypi/requests@2.31.0']


@pytest.mark.parametrize('text', [
    '[]',
    '{}',
    '{"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "left-pad"}]}',
    '{"spdxVersion": "SPDX-2.3", "packages": []}',
])
def test_a_bom_without_a_matched_package_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        packages_of_sbom(text)
