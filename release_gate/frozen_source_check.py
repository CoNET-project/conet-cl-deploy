#!/usr/bin/env python3
# Frozen-source QA check for the conet-cl-deploy repository.
#
# Usage (run on a `git archive` export of a frozen commit, never on a working tree):
#   python3 -I -B release_gate/frozen_source_check.py EXPORT_DIR
#   python3 -I -B release_gate/frozen_source_check.py EXPORT_DIR --scan-only --manifest FILE
#
# Read-only: the checker only reads EXPORT_DIR and writes to stdout. It makes no network calls.
# Exit codes: 0 = PASS, 1 = FAIL, 2 = usage or read error.
# The last line is "RESULT PASS" or "RESULT FAIL". With --scan-only it is "RESULT SCAN-ONLY" when
# the scan itself completed. That line only means the scan ran; it is not a gate pass.
#
# Checks, in order:
#   1. pins: release_gate/frozen_source_check.py and release_gate/qa-markers.json must match
#      release_gate/GATE.expected.sha256. These two files are pinned, not scanned, because they
#      contain the marker words by design. Any byte change in them fails this check.
#   2. file set: every path in the export must be a regular file listed in the manifest's fileSet,
#      and every listed path must exist. Symbolic links and other non-regular entries fail.
#   3. marker scan: every other file is scanned line by line for the marker categories in the
#      manifest. A hit prints file, line and category only; the line content is never printed.
#   4. exemptions: only the entries in the manifest, bound to file, category, literal, file sha256
#      and count. A sha256 mismatch or a count mismatch is an error.
#   5. sensitive shapes are markers too: non-loopback IPv4 addresses and PEM private-key headers.
#
# --scan-only prints raw hit counts per category and per file, with no pins, no file-set check and
# no exemptions. --manifest FILE takes the marker list from FILE instead of EXPORT_DIR (the main head
# has no manifest, so the candidate's manifest is used there). It is used to compare a merge result
# with the main head.

import hashlib
import json
import os
import re
import sys

PIN_FILE = 'release_gate/GATE.expected.sha256'
MANIFEST = 'release_gate/qa-markers.json'
CHECKER = 'release_gate/frozen_source_check.py'
PINNED_NOT_SCANNED = (CHECKER, MANIFEST)

FAILS = []


def say(line):
    sys.stdout.write(line + '\n')


def fail(category, detail):
    FAILS.append((category, detail))
    say('FAIL %s %s' % (category, detail))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def walk(root):
    """Return (regular_files, problems). Paths are POSIX relative paths. Never follows symlinks."""
    files, problems = [], []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if os.path.islink(full):
                problems.append(('SYMLINK', rel))
            elif os.path.isdir(full):
                continue
            elif os.path.isfile(full):
                files.append(rel)
            else:
                problems.append(('NONREGULAR', rel))
    return sorted(files), problems


def main(argv):
    scan_only = '--scan-only' in argv
    manifest_path = None
    args = []
    it = iter(argv)
    for a in it:
        if a == '--scan-only':
            continue
        if a == '--manifest':
            manifest_path = next(it, None)
            continue
        args.append(a)
    if len(args) != 1 or not os.path.isdir(args[0]):
        say('usage: frozen_source_check.py EXPORT_DIR [--scan-only] [--manifest FILE]')
        say('RESULT FAIL')
        return 2
    root = os.path.abspath(args[0])

    try:
        if manifest_path is None:
            manifest_path = os.path.join(root, MANIFEST)
        manifest = json.loads(read_bytes(manifest_path).decode('utf-8'))
    except (OSError, ValueError) as e:
        say('READ_ERROR manifest %s' % type(e).__name__)
        say('RESULT FAIL')
        return 2

    files, problems = walk(root)
    for category, rel in problems:
        fail(category, rel)

    markers = [(m['id'], re.compile(m['regex'])) for m in manifest['markers']]
    hits = {}          # (rel, marker_id) -> set of line numbers
    for rel in files:
        if rel in PINNED_NOT_SCANNED:
            continue
        try:
            text = read_bytes(os.path.join(root, rel)).decode('utf-8')
        except UnicodeDecodeError:
            fail('DECODE', rel)
            continue
        for lineno, line in enumerate(text.split('\n'), 1):
            for mid, rx in markers:
                if rx.search(line):
                    hits.setdefault((rel, mid), set()).add(lineno)

    if scan_only:
        per_kind = {}
        for (rel, mid), lines in hits.items():
            per_kind[mid] = per_kind.get(mid, 0) + len(lines)
        for mid, _ in markers:
            say('COUNT %s %d' % (mid, per_kind.get(mid, 0)))
        for (rel, mid), lines in sorted(hits.items()):
            say('FILE %s %s %d' % (rel, mid, len(lines)))
        say('RESULT SCAN-ONLY' if not FAILS else 'RESULT FAIL')
        return 0 if not FAILS else 1

    # 1. pins
    try:
        pins = {}
        for line in read_bytes(os.path.join(root, PIN_FILE)).decode('utf-8').splitlines():
            if line.strip():
                digest, path = line.split(None, 1)
                pins[path.strip()] = digest.lower()
    except (OSError, ValueError) as e:
        say('READ_ERROR pin %s' % type(e).__name__)
        say('RESULT FAIL')
        return 2
    for rel in PINNED_NOT_SCANNED:
        if rel not in pins:
            fail('PIN', 'not listed: ' + rel)
            continue
        if not os.path.isfile(os.path.join(root, rel)):
            fail('PIN', 'missing: ' + rel)
            continue
        if sha256_bytes(read_bytes(os.path.join(root, rel))) != pins[rel]:
            fail('PIN', 'sha256 mismatch: ' + rel)

    # 2. file set
    listed = set(manifest['fileSet'])
    present = set(files)
    for rel in sorted(present - listed):
        fail('FILESET', 'extra: ' + rel)
    for rel in sorted(listed - present):
        fail('FILESET', 'missing: ' + rel)

    # 4. exemptions (before reporting marker hits)
    exempted = set()
    for ex in manifest.get('exemptions', []):
        rel, mid = ex['file'], ex['marker']
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            fail('EXEMPT', 'file missing: ' + rel)
            continue
        if sha256_bytes(read_bytes(path)) != ex['sha256']:
            fail('EXEMPT', 'sha256 mismatch: %s (%s)' % (rel, mid))
            continue
        text_lines = read_bytes(path).decode('utf-8').split('\n')
        lines = sorted(hits.get((rel, mid), set()))
        matched = [n for n in lines if ex['literal'] in text_lines[n - 1]]
        if len(matched) != ex['count']:
            fail('EXEMPT', 'count mismatch: %s (%s) expected %d found %d' % (rel, mid, ex['count'], len(matched)))
            continue
        for n in matched:
            exempted.add((rel, mid, n))

    # 3 and 5. marker hits
    for (rel, mid), lines in sorted(hits.items()):
        for n in sorted(lines):
            if (rel, mid, n) in exempted:
                continue
            fail('MARKER-' + mid, '%s:%d' % (rel, n))

    say('SCANNED files=%d markers=%d exemptions=%d' % (len(files), len(markers), len(manifest.get('exemptions', []))))
    say('RESULT PASS' if not FAILS else 'RESULT FAIL')
    return 0 if not FAILS else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
