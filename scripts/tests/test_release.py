import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('release', Path(__file__).parents[1] / 'release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ('bot', 'orchestrator'):
            (self.root / name).mkdir()
            (self.root / name / 'pyproject.toml').write_text('[project]\nversion = "0.1.0"\n')
        (self.root / 'CHANGELOG.md').write_text(
            '# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-12-13\n\n### Added\n\n- Item\n\n## [0.0.1] - 2026-01-01\n\n- Old\n'
        )

    def test_extract_section(self):
        notes, prerelease = release.validate('v0.1.0', self.root)
        self.assertIn('- Item', notes)
        self.assertNotIn('- Old', notes)
        self.assertFalse(prerelease)

    def test_bad_versions_and_missing_notes(self):
        for tag in ('v01.1.0', 'v0.1.0-01', 'v0.1.0+build', 'v0.1.1', 'v0.1.0-rc.1'):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.validate(tag, self.root)

    def test_prerelease(self):
        path = self.root / 'CHANGELOG.md'
        path.write_text('## [0.1.0-rc.1] - 2026-12-13\n\n- Candidate\n')
        self.assertTrue(release.validate('v0.1.0-rc.1', self.root)[1])

    def test_duplicate_and_invalid_date(self):
        path = self.root / 'CHANGELOG.md'
        for text in ('## [0.1.0] - 2026-99-99\n- X\n', '## [0.1.0] - 2026-01-01\n- X\n## [0.1.0] - 2026-01-02\n- Y\n'):
            path.write_text(text)
            with self.assertRaises(ValueError):
                release.validate('v0.1.0', self.root)

    def test_manifest(self):
        for component in release.COMPONENTS:
            (self.root / f'{component}.txt').write_text('sha256:' + 'a' * 64)
        result = release.manifest('v0.1.0', 'b' * 40, self.root)
        self.assertEqual(len(result['images']), 3)
        self.assertEqual(result['images']['agent'], 'ghcr.io/illmouse/wgoctopus-agent@sha256:' + 'a' * 64)
        (self.root / 'bot.txt').write_text('invalid')
        with self.assertRaises(ValueError):
            release.manifest('v0.1.0', 'b' * 40, self.root)


if __name__ == '__main__':
    unittest.main()

class RemoteReleaseTests(unittest.TestCase):
    def test_existing_release_and_api_errors(self):
        from unittest.mock import patch
        from urllib.error import HTTPError
        import io

        def error(code):
            return HTTPError('https://example.test', code, 'error', {}, None)

        with patch.object(release.urllib.request, 'urlopen', return_value=io.BytesIO(b'{}')):
            with self.assertRaisesRegex(ValueError, 'already exists'):
                release.check_remote('v1.0.0', 'https://example.test', 'owner/repo', 'token')
        with patch.object(release.urllib.request, 'urlopen', side_effect=error(403)):
            with self.assertRaisesRegex(ValueError, 'HTTP 403'):
                release.check_remote('v1.0.0', 'https://example.test', 'owner/repo', 'token')

    def test_stable_version_order_and_prereleases(self):
        from unittest.mock import patch
        from urllib.error import HTTPError
        import io
        import json

        def check(tag, releases):
            missing = HTTPError('https://example.test', 404, 'missing', {}, None)
            with patch.object(release.urllib.request, 'urlopen', side_effect=[missing, io.BytesIO(json.dumps(releases).encode())]):
                release.check_remote(tag, 'https://example.test', 'owner/repo', 'token')

        published = [{'tag_name': 'v1.9.0', 'draft': False, 'prerelease': False}]
        check('v1.10.0', published)
        with self.assertRaises(ValueError):
            check('v1.8.9', published)
        check('v1.0.0-rc.1', published)
        check('v1.0.0', [{'tag_name': 'v9.0.0-rc.1', 'draft': False, 'prerelease': True}])
