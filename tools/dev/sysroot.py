#!/usr/bin/env python3
"""sysroot.py <package.zip> <folder>: takes out of Google's system image package what tools/mkimage.py needs. The package is
https://dl.google.com/android/repository/sys-img/aosp_atd/arm64-v8a-32_r01.zip (508 MB), in the SDK manager system-images;android-32;aosp_atd;arm64-v8a.

The image in it is a disk: a GPT, a partition with others in it (liblp of AOSP, "super"), and one of those is ext4 with /system. The modules of Android (APEX/CAPEX) are
ZIP files there with an ext4 of their own (a .capex wraps original_apex). debugfs (package e2fsprogs) reads both without a mount and without root. For a while this takes 1 GB beside the folder.
The texts about licences that come with the system and with each module are kept: mkimage.py puts those that matter into the image."""
import os, re, shutil, struct, subprocess, sys, zipfile

WANT = ['build.prop', 'apex', 'bin/linker64', 'etc/fonts.xml', 'etc/security', 'fonts', 'framework', 'lib64', 'usr/share/zoneinfo']
MODULES = ['com.android.' + m for m in 'appsearch art conscrypt i18n ipsec media mediaprovider os.statsd permission runtime scheduling sdkext tethering tzdata wifi'.split()]
at = lambda f, b, o=0: struct.unpack_from('<' + f, b, o)

def varint(b, i):
    v = s = 0
    while True:
        if i >= len(b) or s > 63: sys.exit('bad apex_manifest.pb')
        c = b[i]; i += 1; v |= (c & 127) << s; s += 7
        if c < 128: return v, i

def apex_name(m):
    i = 0
    while i < len(m):
        tag, i = varint(m, i); num, wire = tag >> 3, tag & 7
        if num == 0: sys.exit('bad apex_manifest.pb')
        if wire == 0: _, i = varint(m, i)
        elif wire == 1:
            i += 8
            if i > len(m): sys.exit('bad apex_manifest.pb')
        elif wire == 2:
            n, i = varint(m, i)
            if i + n > len(m): sys.exit('bad apex_manifest.pb')
            if num == 1:
                try: return m[i:i + n].decode()
                except UnicodeDecodeError: sys.exit('bad apex_manifest.pb')
            i += n
        elif wire == 5:
            i += 4
            if i > len(m): sys.exit('bad apex_manifest.pb')
        else: sys.exit('bad apex_manifest.pb')
    sys.exit('no name in apex_manifest.pb')

class Disk:
    """The image as it comes out of the ZIP: only forward"""
    def __init__(s, f): s.f, s.pos = f, 0
    def read(s, start, n):
        while s.pos < start: s.pos += len(s.f.read(min(1 << 20, start - s.pos)))
        b = s.f.read(n); s.pos += len(b); return b
    def save(s, start, n, path):
        with open(path, 'wb') as o:
            while n > 0:
                b = s.read(s.pos if s.pos > start else start, min(1 << 20, n)); n -= len(b)
                if not b: sys.exit('the image ends too early')
                if b.count(0) == len(b): o.seek(len(b), 1)
                else: o.write(b)
            o.truncate()

def system(d):
    """Where the partition `system` lies: start and length"""
    b = d.read(0, 1 << 20)
    if b[512:520] != b'EFI PART': sys.exit('this is no disk with a GPT')
    (first,), (n, size) = at('Q', b, 512 + 72), at('II', b, 512 + 80)
    parts = [b[first * 512 + i * size:][:size] for i in range(n)]
    sup = next(at('Q', p, 32)[0] * 512 for p in parts if p[56:].decode('utf-16le').rstrip('\0') == 'super')
    # 4 KB nothing, twice the geometry, then the table (struct LpMetadataHeader)
    h = d.read(sup + 12288, 1 << 16)
    if h[:4] != b'0PLA': sys.exit('no table of partitions in "super"')
    (head,), t = at('I', h, 8), at('12I', h, 80)
    for i in range(t[1]):
        p = h[head + t[0] + i * t[2]:]; name = p[:36].rstrip(b'\0').decode(); _, e, k = at('III', p, 36)
        if name in ('system', 'system_a') and k == 1:
            sectors, kind, start = at('QIQ', h, head + t[3] + e * t[5])
            return sup + start * 512, sectors * 512
    sys.exit('no partition "system" in one piece')

def dump(image, inside, folder):
    os.makedirs(folder, exist_ok=True)
    r = subprocess.run(['debugfs', '-R', f'rdump {inside} {folder}', image], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    # (whose the files were on a phone cannot be kept, and does not matter)
    bad = [l for l in r.stderr.splitlines() if l and not re.match(r'debugfs \d|.*(changing ownership|Operation not permitted)', l)]
    if r.returncode or bad: sys.exit('\n'.join(bad[:9]) or 'debugfs failed')

def main():
    if len(sys.argv) != 3: sys.exit(__doc__)
    if not shutil.which('debugfs', path=os.environ.get('PATH', '') + ':/usr/sbin:/sbin'): sys.exit('debugfs is missing: apt install e2fsprogs')
    os.environ['PATH'] += ':/usr/sbin:/sbin'
    out = os.path.abspath(sys.argv[2]); tmp = out + '.tmp'
    if os.path.exists(out): sys.exit(f'{out} is there already')
    shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    try:
        z = zipfile.ZipFile(sys.argv[1]); d = Disk(z.open('arm64-v8a/system.img')); start, n = system(d)
        print(f'system: {n >> 20} MB'); d.save(start, n, tmp + '/system.img')
        for w in WANT: dump(tmp + '/system.img', '/system/' + w, os.path.dirname(f'{tmp}/x/system/{w}'))
        os.remove(tmp + '/system.img'); os.makedirs(tmp + '/x/apex')
        for a in sorted(os.listdir(tmp + '/x/system/apex')):
            p = f'{tmp}/x/system/apex/{a}'; orig = None
            try:
                with zipfile.ZipFile(p) as outer:
                    if 'original_apex' in outer.namelist():
                        orig = os.path.join(tmp, 'original_apex')
                        with outer.open('original_apex') as src, open(orig, 'wb') as dst: shutil.copyfileobj(src, dst)
                        inner_ctx = zipfile.ZipFile(orig)
                    else:
                        inner_ctx = None
                    try:
                        i = inner_ctx if inner_ctx is not None else outer
                        name = apex_name(i.read('apex_manifest.pb'))
                        if name not in MODULES: continue
                        pay = i.extract('apex_payload.img', tmp)
                        dump(pay, '/', f'{tmp}/x/apex/{name}')
                        os.remove(pay)
                        if 'assets/NOTICE.html.gz' in i.namelist():
                            with open(f'{tmp}/x/apex/{name}/NOTICE.html.gz', 'wb') as o: o.write(i.read('assets/NOTICE.html.gz'))
                    finally:
                        if inner_ctx is not None: inner_ctx.close()
            finally:
                if orig and os.path.exists(orig): os.remove(orig)
            print('module', name)
        shutil.rmtree(tmp + '/x/system/apex')
        with z.open('arm64-v8a/NOTICE.txt') as i, open(tmp + '/x/NOTICE.txt', 'wb') as o: shutil.copyfileobj(i, o)
        os.rename(tmp + '/x', out)
    finally: subprocess.run(['chmod', '-R', 'u+w', tmp]); shutil.rmtree(tmp, ignore_errors=True)
main()
