"""Read one allowlisted text member from public REPROD ZIP using HTTP ranges only.

No malware binaries are fetched or executed. No archive paths are extracted.
All downloads cumulatively stop at 10 MiB; expanded selected text stops at 5 MiB.
Uses only Python standard library. Parent runs this after network is granted.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import urllib.request
import zipfile

URL = 'https://zenodo.org/records/8123115/files/dots.zip?download=1'
BUDGET = 10 * 1024 * 1024
TEXT_LIMIT = 5 * 1024 * 1024
OUT = Path(__file__).resolve().parent / 'reprod-sample'


class RangeReader(io.RawIOBase):
    def __init__(self):
        self.position = 0
        self.downloaded = 0
        self.requests = []
        self.size = None
        self._range(0, 0)

    def _range(self, start, end):
        count = end - start + 1
        if count < 1 or count > BUDGET - self.downloaded:
            raise ValueError('Cumulative 10 MiB network budget would be exceeded')
        req = urllib.request.Request(URL, headers={
            'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity',
            'User-Agent': 'REPROD-text-schema-research/1.0'})
        with urllib.request.urlopen(req, timeout=30) as response:
            if response.status != 206:
                raise ValueError(f'Expected HTTP 206, got {response.status}; body NOT read')
            m = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', response.headers.get('Content-Range', ''))
            if not m or int(m[1]) != start or int(m[2]) != end:
                raise ValueError('Unexpected Content-Range; body NOT read')
            remote_size = int(m[3])
            if self.size is not None and self.size != remote_size:
                raise ValueError('Archive size changed')
            self.size = remote_size
            length = response.headers.get('Content-Length')
            if length is not None and int(length) != count:
                raise ValueError('Unexpected Content-Length; body NOT read')
            data = response.read(count)
            self.downloaded += len(data)
            if len(data) != count:
                raise ValueError('Truncated HTTP range')
            self.requests.append({'start': start, 'end': end, 'bytes': len(data),
                                  'status': response.status, 'content_range': m[0]})
            return data

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        target = offset if whence == 0 else self.position + offset if whence == 1 else self.size + offset
        if not 0 <= target <= self.size:
            raise ValueError('Invalid seek')
        self.position = target
        return target

    def read(self, count=-1):
        count = self.size - self.position if count is None or count < 0 else count
        count = min(count, self.size - self.position)
        if count == 0:
            return b''
        result = self._range(self.position, self.position + count - 1)
        self.position += len(result)
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--member', default='dots/000ec059ab4eaefd2591449c6581b34748d3f90ef1688b9ec6daf5ab58d5da73.dot')
    parser.add_argument('--list-only', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'dots/[0-9a-f]{64}\.dot', args.member):
        raise ValueError('Only a specific dots/<sha256>.dot text member is allowed')
    reader = RangeReader()
    with zipfile.ZipFile(reader) as archive:
        members = archive.infolist()
        meta = {'source_url': URL, 'record_url': 'https://zenodo.org/records/8123115',
                'license': 'CC BY 4.0 (Zenodo record)',
                'archive_published_md5': 'd9e3f24ba36a9b9503a55eb1cf677345',
                'archive_full_hash_verified': False, 'archive_size': reader.size,
                'archive_member_count': len(members),
                'small_dot_members': [{'member': m.filename, 'bytes': m.file_size,
                                      'compressed_bytes': m.compress_size, 'crc32': f'{m.CRC:08x}'}
                                     for m in members if re.fullmatch(r'dots/[0-9a-f]{64}\.dot', m.filename)
                                     and m.file_size <= TEXT_LIMIT]}
        if not args.list_only:
            info = archive.getinfo(args.member)
            if info.file_size > TEXT_LIMIT:
                raise ValueError('Selected text member exceeds 5 MiB expanded cap')
            if info.flag_bits & 1:
                raise ValueError('Encrypted ZIP member refused')
            if info.compress_size > BUDGET - reader.downloaded:
                raise ValueError('Selected member exceeds remaining network budget')
            data = archive.read(info)
            text = data.decode('utf-8')
            if '\x00' in text:
                raise ValueError('Binary-looking content refused')
            OUT.mkdir(parents=True, exist_ok=True)
            destination = OUT / 'sample.dot.txt'
            destination.write_bytes(data)
            meta['selected'] = {'member': info.filename, 'bytes': len(data),
                                'compressed_bytes': info.compress_size, 'crc32': f'{info.CRC:08x}',
                                'sha256': hashlib.sha256(data).hexdigest(),
                                'malware_sha256_label': Path(info.filename).stem,
                                'local_file': str(destination),
                                'line_count': len(text.splitlines())}
            print('\n'.join(text.splitlines()[:8]))
        meta['network_bytes'] = reader.downloaded
        meta['http_requests'] = reader.requests
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / 'source-metadata.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
        print(json.dumps({key: value for key, value in meta.items()
                          if key not in {'small_dot_members', 'http_requests'}}, indent=2))


if __name__ == '__main__':
    main()
