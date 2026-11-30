"""Tests for source-manifest and release-package integrity verification tools."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent / 'tools'))
import check_source_manifest
import verify_release_package as verifier


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_gz(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, (data, mode) in sorted(entries.items()):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = mode
            member.uid = member.gid = member.mtime = 0
            archive.addfile(member, io.BytesIO(data))
    import gzip
    return gzip.compress(raw.getvalue(), compresslevel=9, mtime=0)


def write_package(root, entries, *, schema4=True, tamper=False):
    package = root / 'Release-Demo' / 'local-boot-package'
    package.mkdir(parents=True)
    tar_data = tar_gz(entries)
    if tamper:
        tar_data = tar_data[:-20] + bytes([tar_data[-20] ^ 1]) + tar_data[-19:]
    (package / 'persistent').mkdir()
    (package / 'persistent' / 'a6400-film-boot-v15.tar').write_bytes(tar_data)
    bootstrap = b'#!/bin/sh\necho demo\n'
    (package / 'bootstrap-local.sh').write_bytes(bootstrap)

    if schema4:
        bundle_rows = [
            {'path': name, 'bytes': len(data), 'sha256': sha(data), 'mode': f'{mode:o}'}
            for name, (data, mode) in sorted(entries.items())
        ]
        file_rows = [
            {'path': 'bootstrap-local.sh', 'bytes': len(bootstrap), 'sha256': sha(bootstrap), 'mode': '755'},
            {'path': 'persistent/a6400-film-boot-v15.tar', 'bytes': len(tar_data), 'sha256': sha(tar_data), 'mode': '644'},
        ]
        manifest = {
            'schema': 4,
            'package_id': '0123456789abcdef',
            'files': file_rows,
            'bundle_entries': bundle_rows,
        }
    else:
        artifacts = [
            {'dest': name, 'size': len(data), 'sha256': sha(data), 'mode': mode, 'role': 'demo'}
            for name, (data, mode) in sorted(entries.items())
        ]
        manifest = {
            'package_id': '0123456789abcdef',
            'bootstrap_sha256': sha(bootstrap),
            'boot_tar_sha256': sha(tar_data),
            'boot_tar_bytes': len(tar_data),
            'artifacts': artifacts,
        }
    (package / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True))
    return package.parent


class ReleaseVerificationTests(unittest.TestCase):
    def test_source_manifest_matches_public_tree(self):
        self.assertEqual(check_source_manifest.validate(), [])

    def test_schema4_directory_and_zip_verify(self):
        entries = {
            'a6400-demo.elf': (b'demo elf', 0o755),
            'a6400-demo.req': (b'demo req', 0o644),
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package_root = write_package(root, entries)
            result = verifier.verify(package_root)
            self.assertEqual(result['package_id'], '0123456789abcdef')
            self.assertEqual(result['files_verified'], 2)
            self.assertEqual(result['bundle_entries'], 2)

            zip_path = root / 'release.zip'
            with zipfile.ZipFile(zip_path, 'w') as archive:
                for path in package_root.rglob('*'):
                    if path.is_file():
                        archive.write(path, path.relative_to(package_root.parent))
            zipped = verifier.verify(zip_path)
            self.assertEqual(zipped['bundle_entries'], 2)

    def test_schema5_artifact_manifest_verify(self):
        entries = {
            'core.bin': (b'core', 0o644),
            'mods/FilmSimLUT.mod': (b'lut module', 0o644),
            'pcm/a6400-charo-shutter.pcm': (b'pcm', 0o644),
        }
        with tempfile.TemporaryDirectory() as td:
            package_root = write_package(Path(td), entries, schema4=False)
            result = verifier.verify(package_root)
            self.assertEqual(result['files_verified'], 0)
            self.assertEqual(result['bundle_entries'], 3)
            self.assertEqual(result['sha256sums_entries'], 0)

    def test_internal_sha256sums_validate_release_files(self):
        entries = {'core.bin': (b'core', 0o644)}
        with tempfile.TemporaryDirectory() as td:
            package_root = write_package(Path(td), entries, schema4=False)
            readme = package_root / 'README-使用說明.txt'
            readme.write_bytes('使用說明'.encode('utf-8'))
            tool = package_root / 'tools' / 'demo.py'
            tool.parent.mkdir()
            tool.write_bytes(b'print("demo")\n')
            rows = [
                f'{sha(readme.read_bytes())}  {readme.name}',
                f'{sha(tool.read_bytes())}  tools/demo.py',
            ]
            (package_root / 'SHA256SUMS.txt').write_text('\n'.join(rows) + '\n')
            result = verifier.verify(package_root)
            self.assertEqual(result['sha256sums_entries'], 2)

            readme.write_bytes(b'tampered')
            with self.assertRaises(verifier.PackageError):
                verifier.verify(package_root)

    def test_corrupt_tar_fails_closed(self):
        entries = {'a6400-demo.elf': (b'demo elf', 0o755)}
        with tempfile.TemporaryDirectory() as td:
            package_root = write_package(Path(td), entries, tamper=True)
            with self.assertRaises(verifier.PackageError):
                verifier.verify(package_root)

    def test_zip_checksum_and_unsafe_member_validation(self):
        entries = {'a6400-demo.elf': (b'demo elf', 0o755)}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package_root = write_package(root, entries)
            zip_path = root / 'release.zip'
            with zipfile.ZipFile(zip_path, 'w') as archive:
                for path in package_root.rglob('*'):
                    if path.is_file():
                        archive.write(path, path.relative_to(package_root.parent))
            sums = root / 'SHA256SUMS.txt'
            sums.write_text(f'{sha(zip_path.read_bytes())}  {zip_path.name}\n')
            result = verifier.verify(zip_path, sums)
            self.assertEqual(result['zip_checksum_row'], zip_path.name)

            sums.write_text(f'{"0" * 64}  {zip_path.name}\n')
            with self.assertRaises(verifier.PackageError):
                verifier.verify(zip_path, sums)

            for evil_name in ('../evil', '..\\evil'):
                evil_zip = root / 'evil.zip'
                with zipfile.ZipFile(evil_zip, 'w') as archive:
                    archive.writestr(evil_name, 'bad')
                with self.assertRaises(verifier.PackageError):
                    verifier.verify(evil_zip)

    def test_source_manifest_rejects_malformed_and_missing_rows(self):
        data = b'print("demo")\n'
        valid_sha = sha(data)
        rows = [{
            'path': 'test_demo.py',
            'source_sha256': valid_sha,
            'release_sha256': valid_sha,
            'release_adjustments': [],
        }]
        old_root = check_source_manifest.ROOT
        old_manifest = check_source_manifest.MANIFEST
        old_tracked_files = check_source_manifest.tracked_files
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / 'test_demo.py').write_bytes(data)
                manifest_path = root / 'manifest.json'
                check_source_manifest.ROOT = root
                check_source_manifest.MANIFEST = manifest_path
                check_source_manifest.tracked_files = lambda: {'test_demo.py', 'tools/extra.py'}

                rows[0]['source_sha256'] = None
                manifest_path.write_text(json.dumps({'format': 1, 'files': rows}))
                errors = check_source_manifest.validate()
                self.assertTrue(any('source_sha256 格式錯誤' in error for error in errors), errors)
                self.assertTrue(any('tools/extra.py: 缺少 SOURCE_MANIFEST 項目' in error for error in errors), errors)

                (root / 'tools').mkdir()
                extra = b'print("extra")\n'
                (root / 'tools' / 'extra.py').write_bytes(extra)
                rows[0]['source_sha256'] = '0' * 64
                manifest_path.write_text(json.dumps({'format': 1, 'files': rows}))
                changed = check_source_manifest.update_manifest()
                self.assertEqual(changed, ['test_demo.py', 'tools/extra.py'])
                self.assertEqual(check_source_manifest.validate(), [])
        finally:
            check_source_manifest.ROOT = old_root
            check_source_manifest.MANIFEST = old_manifest
            check_source_manifest.tracked_files = old_tracked_files


if __name__ == '__main__':
    unittest.main()
