#!/usr/bin/env python3
"""Verify an extracted or zipped A6400 release boot package without connecting to a camera."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import tempfile
import zipfile

SHA256_RE = re.compile(r'[0-9a-f]{64}')
BOOT_TAR = 'persistent/a6400-film-boot-v15.tar'


class PackageError(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise PackageError(message)


def safe_rel(path, label='path'):
    require(isinstance(path, str) and path, f'{label} must be a non-empty string')
    pure = PurePosixPath(path)
    require(not pure.is_absolute() and '..' not in pure.parts and '\\' not in path
            and re.match(r'^[A-Za-z]:', path) is None,
            f'{label} must stay inside the package: {path}')
    return pure.as_posix()


def parse_mode(value, label):
    if isinstance(value, int):
        return value & 0o7777
    if isinstance(value, str) and re.fullmatch(r'[0-7]{3,4}', value):
        return int(value, 8)
    raise PackageError(f'{label}: invalid file mode {value!r}')


def read_regular(root, rel):
    rel = safe_rel(rel)
    path = root / rel
    require(path.is_file() and not path.is_symlink(), f'missing regular file: {rel}')
    return path.read_bytes()


def safe_extract_zip(zip_path, target):
    with zipfile.ZipFile(zip_path) as archive:
        bad = archive.testzip()
        require(bad is None, f'zip member is corrupt: {bad}')
        for info in archive.infolist():
            name = info.filename
            pure = PurePosixPath(name)
            require(not pure.is_absolute() and '..' not in pure.parts,
                    f'unsafe zip member path: {name}')
        archive.extractall(target)


def locate_package_root(root):
    direct = root / 'local-boot-package' / 'manifest.json'
    if direct.is_file():
        return root
    candidates = sorted(root.glob('*/local-boot-package/manifest.json'))
    require(len(candidates) == 1,
            f'expected exactly one local-boot-package/manifest.json, found {len(candidates)}')
    return candidates[0].parent.parent


def validate_sha256_field(value, label):
    require(isinstance(value, str) and SHA256_RE.fullmatch(value) is not None,
            f'{label}: invalid SHA-256')


def validate_file_rows(package_dir, manifest):
    rows = manifest.get('files')
    if rows is None:
        return []
    require(isinstance(rows, list), 'manifest files must be a list')
    verified = []
    for index, row in enumerate(rows):
        require(isinstance(row, dict), f'files[{index}] must be an object')
        rel = safe_rel(row.get('path'), f'files[{index}].path')
        data = read_regular(package_dir, rel)
        require(row.get('bytes') == len(data),
                f'{rel}: bytes mismatch ({row.get("bytes")} != {len(data)})')
        validate_sha256_field(row.get('sha256'), f'{rel}: sha256')
        require(digest(data) == row['sha256'], f'{rel}: SHA-256 mismatch')
        parse_mode(row.get('mode'), f'{rel}: mode')
        verified.append(rel)
    return verified


def expected_bundle_rows(manifest):
    if 'bundle_entries' in manifest:
        rows = manifest['bundle_entries']
        require(isinstance(rows, list) and rows, 'bundle_entries must be a non-empty list')
        result = []
        for index, row in enumerate(rows):
            require(isinstance(row, dict), f'bundle_entries[{index}] must be an object')
            result.append({
                'path': safe_rel(row.get('path'), f'bundle_entries[{index}].path'),
                'bytes': row.get('bytes'),
                'sha256': row.get('sha256'),
                'mode': row.get('mode'),
                'label': f'bundle_entries[{index}]',
            })
        return result

    rows = manifest.get('artifacts')
    require(isinstance(rows, list) and rows,
            'manifest must contain bundle_entries or release artifacts')
    result = []
    for index, row in enumerate(rows):
        require(isinstance(row, dict), f'artifacts[{index}] must be an object')
        result.append({
            'path': safe_rel(row.get('dest'), f'artifacts[{index}].dest'),
            'bytes': row.get('size'),
            'sha256': row.get('sha256'),
            'mode': row.get('mode'),
            'label': f'artifacts[{index}]',
        })
    return result


def validate_boot_tar(package_dir, manifest):
    tar_data = read_regular(package_dir, BOOT_TAR)
    if 'boot_tar_bytes' in manifest:
        require(manifest['boot_tar_bytes'] == len(tar_data),
                f'{BOOT_TAR}: boot_tar_bytes mismatch')
    if 'boot_tar_sha256' in manifest:
        validate_sha256_field(manifest['boot_tar_sha256'], 'boot_tar_sha256')
        require(digest(tar_data) == manifest['boot_tar_sha256'],
                f'{BOOT_TAR}: boot_tar_sha256 mismatch')

    rows = expected_bundle_rows(manifest)
    expected = {}
    for row in rows:
        path = row['path']
        require(path not in expected, f'duplicate bundle entry: {path}')
        validate_sha256_field(row['sha256'], f'{path}: sha256')
        require(isinstance(row['bytes'], int) and row['bytes'] >= 0,
                f'{path}: invalid byte count')
        row['mode'] = parse_mode(row['mode'], f'{path}: mode')
        expected[path] = row

    members = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_data), mode='r:*') as archive:
            for member in archive.getmembers():
                name = safe_rel(member.name, 'tar member')
                if member.isdir():
                    continue
                require(member.isreg(), f'tar member is not a regular file: {name}')
                require(name not in members, f'duplicate tar member: {name}')
                data = archive.extractfile(member).read()
                members[name] = (member, data)
    except tarfile.TarError as error:
        raise PackageError(f'{BOOT_TAR}: invalid tar archive ({error})') from error

    require(set(members) == set(expected),
            'tar entries differ from manifest: '
            f'missing={sorted(set(expected) - set(members))} extra={sorted(set(members) - set(expected))}')
    for name, row in expected.items():
        member, data = members[name]
        require(member.size == row['bytes'] == len(data),
                f'{name}: byte count mismatch')
        require(digest(data) == row['sha256'], f'{name}: SHA-256 mismatch')
        require((member.mode & 0o7777) == row['mode'],
                f'{name}: mode mismatch ({member.mode:o} != {row["mode"]:o})')
    return len(rows), len(tar_data)


def validate_bootstrap(package_dir, manifest):
    data = read_regular(package_dir, 'bootstrap-local.sh')
    if 'bootstrap_sha256' in manifest:
        validate_sha256_field(manifest['bootstrap_sha256'], 'bootstrap_sha256')
        require(digest(data) == manifest['bootstrap_sha256'],
                'bootstrap-local.sh: bootstrap_sha256 mismatch')
    return len(data)


def read_sums(path):
    rows = {}
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        require(len(parts) == 2 and SHA256_RE.fullmatch(parts[0]) is not None,
                f'{path}: invalid SHA256SUMS line {number}')
        rows[parts[1].lstrip('*')] = parts[0]
    return rows


def validate_internal_sums(package_root):
    sums_path = package_root / 'SHA256SUMS.txt'
    if not sums_path.is_file():
        return 0
    rows = read_sums(sums_path)
    for rel, expected_sha in rows.items():
        data = read_regular(package_root, rel)
        require(digest(data) == expected_sha, f'{rel}: SHA256SUMS mismatch')
    return len(rows)


def validate_external_sums(input_path, sums_path):
    rows = read_sums(sums_path)
    input_sha = digest(input_path.read_bytes()) if input_path.is_file() else None
    matches = [name for name in rows if PurePosixPath(name).name == input_path.name]
    require(matches, f'{sums_path}: no checksum row for {input_path.name}')
    require(any(rows[name] == input_sha for name in matches),
            f'{input_path.name}: zip SHA-256 mismatch')
    return matches[0]


def verify(path, sums_path=None):
    require(path.exists(), f'input does not exist: {path}')
    with tempfile.TemporaryDirectory(prefix='a6400-release-verify-') as td:
        if path.is_dir():
            search_root = path
        else:
            require(zipfile.is_zipfile(path), f'input is neither a directory nor a zip: {path}')
            search_root = Path(td)
            safe_extract_zip(path, search_root)

        package_root = locate_package_root(search_root)
        package_dir = package_root / 'local-boot-package'
        manifest_path = package_dir / 'manifest.json'
        try:
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        except json.JSONDecodeError as error:
            raise PackageError(f'manifest.json: invalid JSON ({error})') from error
        require(isinstance(manifest, dict), 'manifest.json must contain an object')
        package_id = manifest.get('package_id')
        require(isinstance(package_id, str) and re.fullmatch(r'[0-9a-f]{16}', package_id) is not None,
                'manifest package_id must be 16 lowercase hex characters')

        files = validate_file_rows(package_dir, manifest)
        bootstrap_bytes = validate_bootstrap(package_dir, manifest)
        bundle_entries, tar_bytes = validate_boot_tar(package_dir, manifest)
        sums_entries = validate_internal_sums(package_root)
        result = {
            'package_id': package_id,
            'package_root': str(package_root),
            'files_verified': len(files),
            'bootstrap_bytes': bootstrap_bytes,
            'bundle_entries': bundle_entries,
            'boot_tar_bytes': tar_bytes,
            'sha256sums_entries': sums_entries,
        }
        if sums_path is not None:
            result['zip_checksum_row'] = validate_external_sums(path, sums_path)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Verify an A6400 release zip or extracted release directory.')
    parser.add_argument('package', type=Path, help='release zip or extracted release directory')
    parser.add_argument('--sums', type=Path, help='optional SHA256SUMS file containing the zip checksum')
    parser.add_argument('--json', action='store_true', help='print machine-readable JSON')
    args = parser.parse_args(argv)

    try:
        result = verify(args.package, args.sums)
    except (PackageError, OSError, zipfile.BadZipFile) as error:
        print(f'RELEASE_PACKAGE_FAIL {error}', file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        print('RELEASE_PACKAGE_OK '
              f"package={result['package_id']} files={result['files_verified']} "
              f"bundle_entries={result['bundle_entries']} boot_tar_bytes={result['boot_tar_bytes']} "
              f"sha256sums_entries={result['sha256sums_entries']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
