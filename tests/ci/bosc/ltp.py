"""Extract only the reviewed crypto executables from a hash-locked RPM.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import ctypes as C
import ctypes.util
from pathlib import Path
from common import sha256, write_json

TESTS = [f'af_alg{i:02d}' for i in range(1, 9)] + ['pcrypt_aead01', 'crypto_user01', 'crypto_user02']


def pcrypt_compat(binary):
    """Adapt the locked test's driver name without changing its assertions."""
    old = b'pcrypt(authenc(hmac(sha256-generic),cbc(aes-generic)))\0'
    new = b'pcrypt(authenc(hmac(sha256-lib),cbc(aes-generic)))\0'
    if binary.count(old) != 1:
        raise ValueError('locked pcrypt test has changed; review compatibility adaptation')
    # Keep ELF offsets and every other byte intact. The original is retained.
    return binary.replace(old, new.ljust(len(old), b'\0'))


def extract(rpm, dest):
    library = ctypes.util.find_library('archive')
    if not library:
        raise ValueError('libarchive is required to extract the locked LTP RPM')
    lib = C.CDLL(library)
    def function(name, result, *args):
        fn = getattr(lib, name)
        fn.restype = result
        fn.argtypes = list(args)
        return fn
    new = function('archive_read_new', C.c_void_p)
    formats = function('archive_read_support_format_all', C.c_int, C.c_void_p)
    filters = function('archive_read_support_filter_all', C.c_int, C.c_void_p)
    op = function('archive_read_open_filename', C.c_int, C.c_void_p, C.c_char_p, C.c_size_t)
    next_header = function('archive_read_next_header', C.c_int, C.c_void_p, C.POINTER(C.c_void_p))
    pathname = function('archive_entry_pathname', C.c_char_p, C.c_void_p)
    size = function('archive_entry_size', C.c_longlong, C.c_void_p)
    mode = function('archive_entry_filetype', C.c_uint, C.c_void_p)
    read = function('archive_read_data', C.c_ssize_t, C.c_void_p, C.c_void_p, C.c_size_t)
    free = function('archive_read_free', C.c_int, C.c_void_p)
    archive = new()
    wanted = {'opt/ltp/testcases/bin/' + name: name for name in TESTS}
    files = {}
    dest.mkdir(parents=True)
    try:
        formats(archive); filters(archive)
        if op(archive, str(rpm).encode(), 65536) != 0:
            raise ValueError('could not open LTP RPM')
        entry = C.c_void_p()
        while True:
            rc = next_header(archive, C.byref(entry))
            if rc == 1: break
            if rc != 0: raise ValueError('malformed LTP RPM')
            path = pathname(entry).decode().removeprefix('./')
            if path not in wanted: continue
            name = wanted[path]
            if name in files or mode(entry) != 0o100000 or not 0 < size(entry) < 16 * 1024 * 1024:
                raise ValueError('invalid LTP executable entry')
            buf = C.create_string_buffer(size(entry))
            if read(archive, buf, len(buf)) != len(buf):
                raise ValueError('truncated LTP entry')
            target = dest / name
            target.write_bytes(buf.raw)
            target.chmod(0o755)
            files[name] = sha256(target)
    finally:
        free(archive)
    if set(files) != set(TESTS):
        raise ValueError('missing locked LTP executables')
    original = dest / 'pcrypt_aead01.original'
    target = dest / 'pcrypt_aead01'
    binary = target.read_bytes()
    adapted = pcrypt_compat(binary)
    target.rename(original)
    target.write_bytes(adapted)
    target.chmod(0o755)
    files[original.name] = sha256(original)
    files[target.name] = sha256(target)
    write_json(dest / 'provenance.json', {'rpm_sha256': sha256(rpm), 'files': files,
        'compatibility': {'test': target.name, 'original': original.name,
                          'change': 'sha256-generic -> sha256-lib; algorithm string only',
                          'reason': 'current Linux SHA256 implementation driver name'}})
