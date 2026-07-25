#!/usr/bin/env python3
"""
Author: VConet
License: MIT

undzip.py — extract .dzip archives.

-------------------------
A ``.dzip`` archive is byte-for-byte a standard ZIP file in which the
two-byte record-signature prefix ``PK`` (0x504B) has been replaced with
``UA`` (0x5541). Every other field — header layout, little-endian sizes,
deflate payload, central directory, EOCD — is plain ZIP.

    Local file header            UA 03 04   (ZIP: PK 03 04)
    Data descriptor              UA 07 08   (ZIP: PK 07 08)
    Central-directory header     UA 01 02   (ZIP: PK 01 02)
    End of central directory     UA 05 06   (ZIP: PK 05 06)

Supported:
  * compression methods 0 (Stored) and 8 (Deflate, raw stream)
  * trailing data descriptors (general-purpose flag bit 3): the local
    header then carries zeroed sizes/CRC and the real values live in the
    descriptor — we always trust the central directory, so descriptors
    are simply skipped
  * Unix permissions / directory entries (external attributes, high word)
  * WinZip AES encryption (compression method 99): AES-128/192/256 in
    CTR mode (little-endian counter from 1) with PBKDF2-HMAC-SHA1 key
    derivation (1000 iterations), authenticated with a trailing
    HMAC-SHA1. Requires the optional ``pycryptodome`` package and a
    password (``-p``). The dzip encoder appends one random byte
    (1..241, per-archive) to the password before PBKDF2, so the tool
    recovers it by trying the password with each appended byte 1..255
    (verified via the 80-bit HMAC, no false positives). Traditional
    ZipCrypto (flag bit 0 with method != 99) is not supported.

This is a pure-Python reader; it does not fall back to the stdlib
``zipfile`` module because the on-disk signatures are non-standard.
"""

import argparse
import binascii
import hmac as _hmac
import os
import struct
import sys
import zlib

# --- signatures (UA-variant of the ZIP magic) -----------------------------
SIG_LOCAL      = b"UA\x03\x04"
SIG_DESCRIPTOR = b"UA\x07\x08"
SIG_CENTRAL    = b"UA\x01\x02"
SIG_EOCD       = b"UA\x05\x06"

# --- struct layouts (everything after the 4-byte signature) ---------------
# local file header
LFH = struct.Struct("<HHHHHIIIHH")          # ver, flags, method, mtime, mdate,
                                            # crc, comp, uncomp, namelen, extralen
# central-directory file header
CDFH = struct.Struct("<HHHHHHIIIHHHHHII")   # vmade, vneed, flags, method, mtime,
                                            # mdate, crc, comp, uncomp, namelen,
                                            # extralen, commentlen, disk, iattr,
                                            # eattr, localhdr_offset
# end of central directory
EOCD = struct.Struct("<HHHHIIH")            # disk, cd_disk, n_disk, n_total,
                                            # cd_size, cd_offset, comment_len

LFH_SIZE  = 4 + LFH.size      # 30
CDFH_SIZE = 4 + CDFH.size     # 46
EOCD_SIZE = 4 + EOCD.size     # 22

# --- WinZip AES (compression method 99) -----------------------------------
AES_HEADER_ID = 0x9901        # extra-field header id for the AES record
# strength byte -> (key size, salt size) in bytes
AES_STRENGTH = {1: (16, 8), 2: (24, 12), 3: (32, 16)}
AES_PW_VERIFY = 2             # password-verification bytes after the salt
AES_AUTH_LEN = 10            # trailing HMAC-SHA1 authentication code
AES_ITERATIONS = 1000        # PBKDF2 iteration count (fixed by the spec)


class DzipError(Exception):
    pass


class Entry:
    __slots__ = ("name", "method", "flags", "crc", "comp_size",
                 "uncomp_size", "ext_attr", "version_made_by", "local_offset",
                 "aes")

    def __init__(self, name, method, flags, crc, comp_size, uncomp_size,
                 ext_attr, version_made_by, local_offset, aes=None):
        self.name = name
        self.method = method
        self.flags = flags
        self.crc = crc
        self.comp_size = comp_size
        self.uncomp_size = uncomp_size
        self.ext_attr = ext_attr
        self.version_made_by = version_made_by
        self.local_offset = local_offset
        # WinZip AES params or None: (key_size, salt_size, actual_method)
        self.aes = aes

    @property
    def is_dir(self):
        return self.name.endswith("/")

    @property
    def is_aes(self):
        return self.method == 99

    @property
    def is_encrypted(self):
        # bit 0 of the general-purpose flag marks an encrypted entry
        return bool(self.flags & 0x0001)

    @property
    def effective_method(self):
        # AES entries carry the real method inside the AES extra field
        return self.aes[2] if self.aes else self.method

    @property
    def host_unix(self):
        # upper byte of "version made by" == 3 means Unix
        return (self.version_made_by >> 8) == 3

    @property
    def unix_mode(self):
        # external attributes: high 16 bits hold the Unix st_mode
        return (self.ext_attr >> 16) & 0xFFFF


def find_eocd(data):
    """Locate the end-of-central-directory record.

    .dzip archives append a fixed 64-byte footer *after* the EOCD (with
    comment_len == 0), so we cannot assume the EOCD sits at the very end
    of the file. Instead we scan backwards for the signature and, for
    each candidate, require both that its comment length fits within the
    file and that the central-directory offset it declares actually
    points at a central-directory header. The last candidate that
    satisfies both wins.
    """
    max_back = min(len(data), 22 + 0xFFFF)
    start = len(data) - max_back
    pos = data.rfind(SIG_EOCD, start)
    while pos != -1:
        if pos + EOCD_SIZE <= len(data):
            (_d, _cd, _nd, _nt, _sz, cd_offset,
             comment_len) = EOCD.unpack(data[pos + 4:pos + 22])
            if (pos + EOCD_SIZE + comment_len <= len(data)
                    and 0 <= cd_offset < pos
                    and data[cd_offset:cd_offset + 4] == SIG_CENTRAL):
                return pos
        pos = data.rfind(SIG_EOCD, start, pos)
    raise DzipError("end-of-central-directory signature 'UA 05 06' not found; "
                    "not a .dzip archive or file is truncated")


def read_central_directory(data):
    """Parse the EOCD + central directory, returning a list of Entry."""
    eocd_pos = find_eocd(data)
    (_disk, _cd_disk, _n_disk, n_total,
     _cd_size, cd_offset, _comment) = EOCD.unpack(
        data[eocd_pos + 4:eocd_pos + 22])

    entries = []
    p = cd_offset
    for _ in range(n_total):
        if data[p:p + 4] != SIG_CENTRAL:
            raise DzipError(f"expected central-directory header at "
                            f"offset {p:#x}, found {data[p:p+4]!r}")
        (vmade, _vneed, flags, method, _mt, _md, crc, comp, uncomp,
         nlen, elen, clen, _diskn, _iattr, eattr,
         loff) = CDFH.unpack(data[p + 4:p + 46])
        name = data[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        extra = data[p + 46 + nlen:p + 46 + nlen + elen]
        aes = parse_aes_extra(extra) if method == 99 else None
        entries.append(Entry(name, method, flags, crc, comp, uncomp,
                             eattr, vmade, loff, aes))
        p += CDFH_SIZE + nlen + elen + clen
    return entries


def parse_aes_extra(extra):
    """Extract WinZip AES params from an extra field.

    Returns ``(key_size, salt_size, actual_method)`` if an AES record
    (header id 0x9901) is present, else ``None``.
    """
    p = 0
    while p + 4 <= len(extra):
        hid, dsize = struct.unpack_from("<HH", extra, p)
        p += 4
        if p + dsize > len(extra):
            break
        if hid == AES_HEADER_ID and dsize >= 7:
            vver, _vid, strength, actual = struct.unpack_from("<H2sBH",
                                                               extra, p)
            ks = AES_STRENGTH.get(strength)
            if ks:
                # (key_size, salt_size, actual_method, ae_vendor_version)
                # AE-1 (vver 1) keeps the real CRC; AE-2 (vver 2) zeroes it.
                return (ks[0], ks[1], actual, vver)
        p += dsize
    return None


def read_local_data(data, entry):
    """Return the (possibly compressed) raw bytes for one entry.

    The local header carries its own name/extra lengths which can differ
    from the central directory's, so we re-read them here to find where
    the payload starts. The payload length always comes from the central
    directory (the local copy may be zeroed when a data descriptor is
    used).
    """
    p = entry.local_offset
    if data[p:p + 4] != SIG_LOCAL:
        raise DzipError(f"{entry.name}: expected local file header at "
                        f"offset {p:#x}, found {data[p:p+4]!r}")
    (_ver, _flags, _method, _mt, _md, _crc, _comp, _uncomp,
     nlen, elen) = LFH.unpack(data[p + 4:p + 30])
    data_start = p + LFH_SIZE + nlen + elen
    return data[data_start:data_start + entry.comp_size]


def decompress(raw, method, name):
    if method == 0:            # Stored
        return raw
    if method == 8:            # Deflate — raw stream, no zlib header
        try:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
        except zlib.error as e:
            raise DzipError(f"{name}: deflate decompression failed: {e}")
    raise DzipError(f"{name}: unsupported compression method {method}")


def _load_crypto():
    """Lazy-import the AES primitives (only needed for encrypted entries)."""
    try:
        from Crypto.Cipher import AES
        from Crypto.Util import Counter
    except ImportError as e:
        raise DzipError("AES decryption needs the 'pycryptodome' package "
                        f"(pip install pycryptodome): {e}")
    return AES, Counter


def decrypt_aes(stored, candidate_passwords, aes, name):
    """Decrypt one WinZip-AES entry, trying a list of candidate passwords.

    ``stored`` is the raw local payload: ``salt || pw_verify(2) ||
    ciphertext || auth_code(10)``. ``aes`` is ``(key_size, salt_size,
    actual_method, ae_version)``. ``candidate_passwords`` is tried in
    order; the first whose PBKDF2 verify *and* HMAC-SHA1 auth code both
    match is used. Returns ``(decrypted_stream, used_password)``.

    The dzip encoder appends one random byte (1..241) to the user's
    password before deriving the AES key, so callers should pass the raw
    password plus ``password + bytes([b])`` for b in 1..255. The byte is
    per-archive, so the winning password can be cached and reused.
    """
    import hashlib
    key_size, salt_size, _actual, _vver = aes
    if len(stored) < salt_size + AES_PW_VERIFY + AES_AUTH_LEN:
        raise DzipError(f"{name}: AES payload too short")
    salt = stored[:salt_size]
    pw_verify = stored[salt_size:salt_size + AES_PW_VERIFY]
    auth_code = stored[-AES_AUTH_LEN:]
    ciphertext = stored[salt_size + AES_PW_VERIFY:-AES_AUTH_LEN]
    dklen = 2 * key_size + AES_PW_VERIFY

    AES, Counter = _load_crypto()
    for pw in candidate_passwords:
        # PBKDF2-HMAC-SHA1 (WinZip AES fixes iterations at 1000).
        dk = hashlib.pbkdf2_hmac("sha1", pw, salt, AES_ITERATIONS, dklen)
        # Cheap 16-bit verify filters most wrong passwords first...
        if not _hmac.compare_digest(
                dk[2 * key_size:2 * key_size + AES_PW_VERIFY], pw_verify):
            continue
        # ...then the 80-bit HMAC auth code confirms it definitively.
        mac = _hmac.new(dk[key_size:2 * key_size], ciphertext,
                        hashlib.sha1).digest()
        if not _hmac.compare_digest(mac[:AES_AUTH_LEN], auth_code):
            continue
        # AES-CTR: 128-bit *little-endian* counter starting at 1.
        ctr = Counter.new(128, initial_value=1, little_endian=True)
        plain = AES.new(dk[:key_size], AES.MODE_CTR,
                        counter=ctr).decrypt(ciphertext)
        return plain, pw

    raise DzipError(f"{name}: AES password verification failed "
                    "(wrong password, or appended byte not in 1..255)")


def safe_join(out_dir, name):
    """Join ``name`` onto ``out_dir`` and refuse paths that escape it."""
    # Normalise separators and strip any leading '/'.
    rel = name.replace("\\", "/")
    if rel.startswith("/"):
        rel = rel.lstrip("/")
    # Resolve and verify the final path stays inside out_dir.
    base = os.path.abspath(out_dir)
    target = os.path.abspath(os.path.join(base, rel))
    if target != base and not target.startswith(base + os.sep):
        raise DzipError(f"unsafe path escapes output directory: {name!r}")
    return target


def method_label(e):
    if e.is_aes:
        bits = e.aes[0] * 8            # key size -> AES-128/192/256
        return f"AES{bits}"
    if e.method == 0:
        return "Stored"
    if e.method == 8:
        return "Defl"
    return str(e.method)


def list_entries(entries, stream):
    stream.write(f"  Length   Method    Size  CRC-32     Name\n")
    stream.write(f"  ------   ------    ----  ------     ----\n")
    total_u = total_c = 0
    for e in entries:
        total_u += e.uncomp_size
        total_c += e.comp_size
        stream.write(f"{e.uncomp_size:>8}  {method_label(e):<6}  "
                     f"{e.comp_size:>6}  {e.crc:08x}   {e.name}\n")
    stream.write(f"  ------   ------    ----  ------     ----\n")
    stream.write(f"{total_u:>8}            {total_c:>6}  "
                 f"{len(entries)} entries\n")


def extract(data, entries, out_dir, password=None):
    os.makedirs(out_dir, exist_ok=True)
    deferred_dir_modes = []   # apply directory perms after all writes
    # The dzip appender byte is per-archive; cache the winning password.
    aes_pw_cache = None
    pw_bytes = password.encode("utf-8") if password is not None else None

    for e in entries:
        target = safe_join(out_dir, e.name)

        if e.is_dir:
            os.makedirs(target, exist_ok=True)
            if e.host_unix:
                deferred_dir_modes.append((target, e.unix_mode & 0o7777))
            continue

        os.makedirs(os.path.dirname(target), exist_ok=True)
        raw = read_local_data(data, e)

        if e.is_aes:
            if pw_bytes is None:
                raise DzipError(f"{e.name}: entry is AES-encrypted; "
                                "supply a password with -p")
            # Candidate passwords: the cached winner first (same byte for
            # every entry in an archive), then the raw password, then the
            # raw password with each possible appended byte 1..255. The
            # dzip encoder appends exactly one such byte before PBKDF2.
            cands = []
            if aes_pw_cache is not None:
                cands.append(aes_pw_cache)
            cands.append(pw_bytes)
            cands.extend(pw_bytes + bytes((b,)) for b in range(1, 256))
            raw, used = decrypt_aes(raw, cands, e.aes, e.name)
            aes_pw_cache = used
            method = e.effective_method
        elif e.is_encrypted:
            raise DzipError(f"{e.name}: traditional ZipCrypto encryption "
                            "is not supported")
        else:
            method = e.method

        payload = decompress(raw, method, e.name)

        if len(payload) != e.uncomp_size:
            raise DzipError(f"{e.name}: size mismatch "
                            f"(got {len(payload)}, expected {e.uncomp_size})")
        # AE-2 zeroes the CRC; the HMAC already authenticated the data, so
        # only verify the CRC when one is actually stored.
        if not (e.is_aes and e.aes[3] == 2 and e.crc == 0):
            actual_crc = binascii.crc32(payload) & 0xFFFFFFFF
            if actual_crc != e.crc:
                raise DzipError(f"{e.name}: CRC mismatch "
                                f"(got {actual_crc:08x}, expected {e.crc:08x})")

        with open(target, "wb") as fh:
            fh.write(payload)
        if e.host_unix:
            os.chmod(target, e.unix_mode & 0o7777)

    # Apply directory permissions last so restrictive modes never block
    # the writes above.
    for target, mode in deferred_dir_modes:
        os.chmod(target, mode)


def load(path):
    with open(path, "rb") as fh:
        return fh.read()


def process(path, out_dir, list_only, password=None):
    data = load(path)
    if data[:4] not in (SIG_LOCAL, SIG_EOCD):
        raise DzipError(f"{path}: not a .dzip archive "
                        f"(bad signature {data[:4]!r})")
    entries = read_central_directory(data)
    if list_only:
        sys.stdout.write(f"Archive: {path}\n")
        list_entries(entries, sys.stdout)
        return
    extract(data, entries, out_dir, password)
    print(f"extracted {len(entries)} entries -> {out_dir}")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="undzip.py",
        description="Extract or list .dzip archives (UA-magic ZIP variant).")
    ap.add_argument("archives", nargs="+", help=".dzip file(s) to read")
    ap.add_argument("-o", "--output", default=".",
                    help="directory to extract into (default: current dir)")
    ap.add_argument("-l", "--list", action="store_true",
                    help="list archive contents instead of extracting")
    ap.add_argument("-p", "--password",
                    help="password for AES-encrypted entries")
    args = ap.parse_args(argv)

    rc = 0
    for path in args.archives:
        try:
            process(path, args.output, args.list, args.password)
        except (DzipError, OSError) as e:
            print(f"{path}: {e}", file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
