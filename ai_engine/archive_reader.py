"""Bounded RAR/7z IO in disposable processes; never use member names as paths.

The worker only decompresses data. Existing file analyzers remain in the caller.
Running a worker as a module also isolates optional native codecs from the API.
"""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys


class ArchiveReadError(Exception):
    pass


class ArchiveExtractionTimeout(ArchiveReadError):
    pass


def unsafe_member_name(name: str) -> bool:
    normalized = name.replace('\\', '/')
    return (not normalized or len(normalized) > 4096 or '\x00' in normalized
            or normalized.startswith('/') or bool(re.match(r'^[A-Za-z]:', normalized))
            or '..' in PurePosixPath(normalized).parts or ':' in normalized)


def find_rar_backend() -> str | None:
    """Check PATH and conventional Windows installations without changing PATH."""
    configured = os.environ.get('SECURECHAT_RAR_BACKEND')
    if configured and Path(configured).is_file():
        return str(Path(configured).resolve())
    for binary in ('unrar', '7z', '7zz', '7za', 'bsdtar', 'unar'):
        if found := shutil.which(binary):
            return found
    if os.name == 'nt':
        for root in (os.environ.get('ProgramFiles', 'C:/Program Files'),
                     os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')):
            for relative in ('7-Zip/7z.exe', 'WinRAR/UnRAR.exe'):
                candidate = Path(root, relative)
                if candidate.is_file():
                    return str(candidate.resolve())
    return None


def run_archive_worker(request: dict, destination: str, timeout: float) -> dict:
    """Kill the entire decoder tree on timeout, including rarfile's CLI child."""
    if timeout <= 0:
        raise ArchiveExtractionTimeout('Archive extraction deadline reached.')
    target = Path(destination)
    command = [sys.executable, '-m', 'ai_engine.archive_reader', str(target)]
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, cwd=str(Path(__file__).resolve().parents[1]),
        creationflags=flags, start_new_session=os.name != 'nt',
    )
    try:
        process.communicate(json.dumps(request).encode('utf-8'), timeout=timeout)
    except subprocess.TimeoutExpired as error:
        if os.name == 'nt' and process.poll() is None:
            subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=5, creationflags=flags, check=False)
        elif process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.kill() if process.poll() is None else None
        process.wait(timeout=5)
        raise ArchiveExtractionTimeout('Archive decoder exceeded its extraction time limit.') from error
    if not target.is_file() or target.stat().st_size > 8 * 1024 * 1024:
        raise ArchiveReadError('Archive decoder did not return a bounded result.')
    result = json.loads(target.read_text(encoding='utf-8'))
    if process.returncode != 0:
        raise ArchiveReadError(result.get('error') or 'Archive decoder failed.')
    return result


def _rar_module(backend):
    import rarfile
    if backend:
        name = Path(backend).stem.lower()
        attribute = ('UNRAR_TOOL' if name == 'unrar' else 'UNAR_TOOL' if name == 'unar'
                     else 'BSDTAR_TOOL' if name == 'bsdtar' else
                     'SEVENZIP2_TOOL' if name == '7zz' else 'SEVENZIP_TOOL')
        setattr(rarfile, attribute, backend)
    # Avoid rarfile's compressed temporary-archive optimization. All output
    # belongs to this worker's temporary directory instead.
    rarfile.USE_EXTRACT_HACK = False
    return rarfile


def _metadata(request):
    limit = request['entry_limit']
    kind = request['format']
    if kind == '7-Zip archive':
        import py7zr
        try:
            with py7zr.SevenZipFile(request['path'], 'r', mp=False) as archive:
                password = archive.needs_password()
                infos = archive.list()
                records = [dict(index=i, filename=f.filename, size_bytes=f.uncompressed,
                                compressed_size_bytes=f.compressed, directory=f.is_directory,
                                symlink=f.is_symlink, encrypted=None if password else False,
                                special=not (f.is_file or f.is_directory or f.is_symlink))
                           for i, f in enumerate(infos[:limit])]
                return dict(records=records, member_count=len(infos), count_known=True,
                            directories=sum(f.is_directory for f in infos),
                            total_bytes=sum(f.uncompressed or 0 for f in infos if not f.is_directory),
                            password_required=password, encryption_known=not password)
        except py7zr.exceptions.PasswordRequired:
            return dict(records=[], count_known=False, password_required=True,
                        encryption_known=False, error='Archive headers require a password.')
    rarfile = _rar_module(request.get('backend'))
    with rarfile.RarFile(request['path'], 'r') as archive:
        infos = archive.infolist()
        records = [dict(index=i, filename=f.filename, size_bytes=f.file_size,
                        compressed_size_bytes=f.compress_size, directory=f.is_dir(),
                        symlink=f.is_symlink(), encrypted=f.needs_password(),
                        special=bool(f.file_redir) or (
                            f.host_os == rarfile.RAR_OS_UNIX and stat.S_IFMT(f.mode or 0)
                            not in (0, stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK)),
                        compression_method=f.compress_type)
                   for i, f in enumerate(infos[:limit])]
        # Header parsing can stop early for a truncated RAR. Do not certify it.
        error = archive.strerror()
        return dict(records=records, member_count=len(infos), count_known=not bool(error),
                    directories=sum(f.is_dir() for f in infos),
                    total_bytes=sum(f.file_size for f in infos if not f.is_dir()),
                    password_required=archive.needs_password(), encryption_known=True,
                    solid=archive.is_solid(),
                    error=error)


def _extract_7z(request, folder):
    import py7zr
    from py7zr.io import Py7zIO, WriterFactory
    from py7zr.helpers import get_sanitized_output_path

    specs = request['members']
    expanded = 0
    writers = {}
    allowed = {get_sanitized_output_path(item['filename'], None).as_posix(): item for item in specs}

    class Writer(Py7zIO):
        def __init__(self, item):
            self.item = item
            self.output = open(folder / f"member-{item['index']}", 'xb')
            self.generated = 0
            self.stored = 0
            self.complete = False

        def write(self, data):
            nonlocal expanded
            expanded += len(data)
            if expanded > request['expanded_limit']:
                raise ArchiveReadError('Expanded-byte limit reached during 7z decompression.')
            self.generated += len(data)
            retained = data[:max(0, self.item['byte_limit'] - self.stored)]
            self.output.write(retained)
            self.stored += len(retained)
            return len(data)

        def read(self, size=None):
            return b''

        def seek(self, offset, whence=0):
            return self.generated

        def size(self):
            return self.generated

        def flush(self):
            if not self.output.closed:
                self.output.flush()

        def close(self):
            self.complete = True
            self.output.close()

    class Factory(WriterFactory):
        def create(self, filename):
            if filename not in allowed:
                raise ArchiveReadError('Decoder requested an unapproved member.')
            item = allowed[filename]
            if item['index'] in writers:
                raise ArchiveReadError('Decoder requested a duplicate member destination.')
            writer = Writer(item)
            writers[item['index']] = writer
            return writer

    error = None
    decoder_worker = None
    try:
        # File-object input disables parallel codec workers. max_extract_size
        # includes discarded solid-block data, not just retained prefixes.
        with open(request['path'], 'rb') as source:
            with py7zr.SevenZipFile(source, 'r', mp=False,
                                   max_extract_size=request['expanded_limit']) as archive:
                decoder_worker = archive.worker
                archive.extract(targets=[s['filename'] for s in specs], factory=Factory())
    except Exception as caught:
        error = f'{type(caught).__name__}: {str(caught)[:1200]}'
    finally:
        for writer in writers.values():
            writer.output.close()
        if decoder_worker is not None:
            # py7zr also decodes unselected predecessors in solid blocks into
            # NullIO. They consume the same budget as retained member bytes.
            expanded = max(expanded, decoder_worker._total_extracted)
    return dict(members={str(i): dict(stored=w.stored, expanded=w.generated,
                                      decoded=w.complete and error is None)
                         for i, w in writers.items()}, expanded_bytes=expanded, error=error)


def _extract_rar(request, folder):
    rarfile = _rar_module(request.get('backend'))
    records = {}
    expanded = 0
    with rarfile.RarFile(request['path'], 'r') as archive:
        infos = archive.infolist()
        for item in request['members']:
            count = 0
            try:
                info = infos[item['index']]
                if info.filename != item['filename'] or unsafe_member_name(info.filename) or info.is_symlink():
                    raise ArchiveReadError('Member identity or safety check failed.')
                with archive.open(info) as source, open(folder / f"member-{item['index']}", 'xb') as output:
                    while count < item['byte_limit']:
                        data = source.read(min(65536, item['byte_limit'] - count))
                        if not data:
                            break
                        if expanded + len(data) > request['expanded_limit']:
                            raise ArchiveReadError('Expanded-byte limit reached during RAR decompression.')
                        output.write(data)
                        count += len(data)
                        expanded += len(data)
                records[str(item['index'])] = dict(stored=count, expanded=count,
                                                   decoded=count == info.file_size)
            except Exception as error:
                records[str(item['index'])] = dict(stored=count, expanded=count, decoded=False,
                    error=f'{type(error).__name__}: {str(error)[:1200]}')
    return dict(members=records, expanded_bytes=expanded)


def _worker_main(destination):
    request = json.loads(sys.stdin.buffer.read(1024 * 1024))
    try:
        if request['action'] == 'metadata':
            result = _metadata(request)
        else:
            folder = Path(destination).parent
            result = (_extract_7z(request, folder) if request['format'] == '7-Zip archive'
                      else _extract_rar(request, folder))
    except ImportError as error:
        result = dict(unavailable=True, error=f'Optional archive parser is not installed: {error.name}')
    except Exception as error:
        result = dict(error=f'{type(error).__name__}: {str(error)[:1600]}')
    Path(destination).write_text(json.dumps(result), encoding='utf-8')


if __name__ == '__main__':
    _worker_main(sys.argv[1])
