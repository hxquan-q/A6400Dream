#!/usr/bin/env python3
"""Validate docs/SOURCE_MANIFEST.json against the public source tree."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'docs' / 'SOURCE_MANIFEST.json'
SHA256_RE = re.compile(r'[0-9a-f]{64}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tracked_files():
    raw = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT,
                         check=True, capture_output=True).stdout
    return {name.decode('utf-8') for name in raw.split(b'\0') if name}


def in_manifest_scope(path):
    return (path.startswith(('camera/', 'host-tests/', 'tools/', 'vendor/')) or
            path.startswith('test_') or path == 'synthetic_native_frames.py')


def validate():
    errors = []
    try:
        manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as error:
        return [f'docs/SOURCE_MANIFEST.json: 無法讀取 JSON ({error})']

    if manifest.get('format') != 1:
        errors.append('docs/SOURCE_MANIFEST.json: format 必須為 1')
    rows = manifest.get('files')
    if not isinstance(rows, list) or not rows:
        errors.append('docs/SOURCE_MANIFEST.json: files 必須是非空陣列')
        return errors

    tracked = tracked_files()
    paths = []
    for index, row in enumerate(rows):
        label = f'files[{index}]'
        if not isinstance(row, dict):
            errors.append(f'{label}: 項目必須是物件')
            continue
        path = row.get('path')
        if not isinstance(path, str) or not path:
            errors.append(f'{label}: path 必須是非空字串')
            continue
        paths.append(path)
        if path.startswith('/') or path.startswith('../') or '/../' in path:
            errors.append(f'{path}: 不接受絕對或上層路徑')
            continue
        if path not in tracked:
            errors.append(f'{path}: 不是 Git 已追蹤檔案')
            continue
        file_path = ROOT / path
        if file_path.is_symlink() or not file_path.is_file():
            errors.append(f'{path}: 不是一般檔案')
            continue

        source_sha = row.get('source_sha256', '')
        release_sha = row.get('release_sha256', '')
        adjustments = row.get('release_adjustments')
        if not isinstance(source_sha, str) or SHA256_RE.fullmatch(source_sha) is None:
            errors.append(f'{path}: source_sha256 格式錯誤')
        if not isinstance(release_sha, str) or SHA256_RE.fullmatch(release_sha) is None:
            errors.append(f'{path}: release_sha256 格式錯誤')
        if not isinstance(adjustments, list):
            errors.append(f'{path}: release_adjustments 必須是陣列')
            continue

        current_sha = digest(file_path.read_bytes())
        if release_sha != current_sha:
            errors.append(f'{path}: release_sha256 與公開檔案不符')
        if not adjustments and source_sha != current_sha:
            errors.append(f'{path}: source_sha256 與無調整公開檔案不符')

    duplicates = sorted({path for path in paths if paths.count(path) > 1})
    for path in duplicates:
        errors.append(f'{path}: 重複列於 SOURCE_MANIFEST')
    if paths != sorted(paths):
        errors.append('docs/SOURCE_MANIFEST.json: files 未依 path 排序')

    for path in sorted(path for path in tracked if in_manifest_scope(path) and path not in paths):
        errors.append(f'{path}: 缺少 SOURCE_MANIFEST 項目')
    return errors


def update_manifest():
    manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    rows = manifest.get('files')
    if not isinstance(rows, list):
        raise ValueError('docs/SOURCE_MANIFEST.json: files 必須是陣列')
    by_path = {row.get('path'): row for row in rows if isinstance(row, dict)}
    changed = []
    for path in sorted(path for path in tracked_files() if in_manifest_scope(path)):
        file_path = ROOT / path
        if file_path.is_symlink() or not file_path.is_file():
            continue
        current_sha = digest(file_path.read_bytes())
        row = by_path.get(path)
        if row is None:
            row = {
                'path': path,
                'source_sha256': current_sha,
                'release_sha256': current_sha,
                'release_adjustments': [],
            }
            rows.append(row)
            by_path[path] = row
            changed.append(path)
            continue
        before = (row.get('source_sha256'), row.get('release_sha256'))
        row['release_sha256'] = current_sha
        if not row.get('release_adjustments'):
            row['source_sha256'] = current_sha
        if before != (row.get('source_sha256'), row.get('release_sha256')):
            changed.append(path)
    rows.sort(key=lambda row: row.get('path', '') if isinstance(row, dict) else '')
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return changed


def main(argv=None):
    parser = argparse.ArgumentParser(description='Validate or update docs/SOURCE_MANIFEST.json.')
    parser.add_argument('--write', action='store_true', help='update hashes for tracked public source files first')
    args = parser.parse_args(argv)
    if args.write:
        try:
            changed = update_manifest()
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f'來源清單更新失敗：{error}')
            return 1
        print(f'來源清單已更新：{len(changed)} 個項目變更。')
    errors = validate()
    for error in errors:
        print(error)
    if errors:
        return 1
    row_count = len(json.loads(MANIFEST.read_text(encoding='utf-8'))['files'])
    print(f'來源清單檢查通過：{row_count} 個公開來源檔案雜湊一致。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
