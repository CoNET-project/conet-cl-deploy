#!/usr/bin/python3
"""CL fresh daemon cutover, remote stage tool r6.3.

Public script. It references only public endpoints (GitHub, rpc1, publicrpc). It contains no private host, path,
account or key location. The on-chain contract address it checks is a public value.


Started by the target-side wrapper after the wrapper has cloned this repository at a pinned commit and checked the
sha256 of this file:
    /usr/bin/python3 -I -S -B <this file> '<params JSON>'
Site values (release root, state and lease paths, sockets, local endpoints, expected values) come only from the JSON argument.

Stage P: read-only preflight. Writes nothing. Any uncertain result is FAIL.
Stage B: re-runs P, then builds from the pinned daemon commit, installs the unit (Restart=no, not enabled), makes one
         start, reads back, and removes the one-shot FRESH_START_B drop-in (always attempted after the start).
Output: one JSON line on stdout. Never prints environment values, credential paths, or the argument.
Exit codes: 0 PASS, 1 FAIL, 3 HALTED_IN_PLACE (stage B; evidence kept, nothing rolled back).
Python 3.8 compatible, stdlib only.
"""
import hashlib
import json as _json
import os
import pwd
import re
import shutil
import signal
import stat as _stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request

TOOL_REV = 'r6.3.8'
SCHEMA = 'cl-fresh-cutover-r63'
EXPECTED_COMMIT = '3a223cd8cef0c8a6c79058f735c413c76cd0b6d4'
DAEMON_REPO_URL = 'https://github.com/settleonbase/x402sdk'
DAEMON_BRANCH = None  # set by validate_params from the daemon_branch parameter
TOOL_REPO_URL = 'https://github.com/CoNET-project/conet-cl-deploy'
TOOL_BRANCH = 'main'
V1_UNIT = None  # set by validate_params from the v1_unit parameter
NEW_UNIT = 'conet-cl.service'
UNIT_DIR = '/etc/systemd/system'
UNIT_PATH = UNIT_DIR + '/' + NEW_UNIT
DROPIN_DIR = UNIT_PATH + '.d'
DROPIN = DROPIN_DIR + '/10-fresh-start.conf'
VDR = '0xc71e246DD78B37C2fABc905D340932F28F503433'
CHAIN_ID = 224422
FRESH_B = 2009199
DEPLOY_BLOCK = 2009200
MAX_UNITS = 5000
CHUNK = 500
RPC_PRIMARY = 'https://rpc1.conet.network'
RPC_BACKUP = 'https://publicrpc.conet.network'
RPC_TIMEOUT = 20
TEMPLATE_REL = 'packaging/cl-payout-v2/systemd/conet-cl.service'
MANIFEST_REL = 'packaging/cl-payout-v2/MANIFEST.expected.sha256'
PKG_REL = 'packaging/cl-payout-v2'
GATE_REL = PKG_REL + '/release-gate/frozen-source-check.cjs'
# EIP-1967 implementation slot of the ValidatorDepositRedeem proxy.
IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc'
NON_PATH = '<non-path>'
OUT_LIMIT = 1048576

PARAM_KEYS = frozenset([
    'stage', 'release_name', 'releases_root', 'state_dir', 'state_file', 'lease_file', 'projection_file',
    'projection_gid', 'challenge_socket', 'signer_socket', 'excluded_release_names',
    'v1_unit_file_states_allowed', 'vdr_code_sha256_expected', 'vdr_impl_expected', 'approval_ref',
    'p_receipt_sha256', 'local_rpc_url', 'local_beacon_url', 'key_array_expected', 'v1_unit', 'daemon_branch'])
# Keys left out of the parameter binding: they differ between stage P and stage B by design.
BINDING_EXCLUDED = frozenset(['stage', 'approval_ref', 'p_receipt_sha256'])

REQUIRED_ENV = [
    'CONET_VALIDATOR_CL_PAYMENT_TLS_PORT', 'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_NAME',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_CERT_SHA256', 'CONET_VALIDATOR_CL_PAYMENT_TLS_CA',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_CERT', 'CONET_VALIDATOR_CL_PAYMENT_TLS_KEY',
    'CONET_VALIDATOR_CL_PAYMENT_REQUEST_KEY', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_SIGNER_SOCKET',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_KEY_ARRAY', 'CONET_VALIDATOR_DEPOSIT_RPC_URL',
]
# The four credential keys. Each must be an absolute path in the environment file (checked in P05).
CRED_PATH_ENV = ['CONET_VALIDATOR_CL_PAYMENT_TLS_CA', 'CONET_VALIDATOR_CL_PAYMENT_TLS_CERT',
                 'CONET_VALIDATOR_CL_PAYMENT_TLS_KEY', 'CONET_VALIDATOR_CL_PAYMENT_REQUEST_KEY']
# Every name the daemon reads at start: the import closure of the entry point and the reporter, at the pinned commit.
DAEMON_READ_KEYS = frozenset([
    'BASE_BEAMIO_USER_CARD_MEMBERSHIP_GATE_LIB',
    'CONET_BEAMIO_USER_CARD_MEMBERSHIP_GATE_LIB',
    'CONET_CLAIM_BOOT_ID',
    'CONET_CL_GUARDIAN_DB_FILE',
    'CONET_CL_PROJECT_PUBKEYS_FILE',
    'CONET_REFERRAL_MERCHANT_SHARE_MODULE',
    'CONET_REFERRAL_PURCHASE_SPLIT_V1',
    'CONET_RPC_HTTP_TIMEOUT_MS',
    'CONET_USER_CARD_BEACON',
    'CONET_USER_CARD_BEACON_IMPL',
    'CONET_VALIDATOR_BEACON_REST_URL',
    'CONET_VALIDATOR_CL_FLUSH_JOB_WATCHDOG_MS',
    'CONET_VALIDATOR_CL_INTENT_WAIT_ALERT_MS',
    'CONET_VALIDATOR_CL_PAYMENT_REQUEST_KEY',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_CA',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_CERT',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_KEY',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_PORT',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_CERT_SHA256',
    'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_NAME',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_ALLOWLIST_FILE',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_ALLOW_FRESH_STATE',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_CALLDATA_PER_ENTRY',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_CHUNKS_PER_TICK',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_CHUNK_BLOCKS',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_CONFIRMATION_DEPTH',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_DEPLOY_BLOCK',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_DRY_RUN',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_ESTIMATE_FROM',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_FRESH_START_B',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_FROM',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_GAS_BASE',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_GAS_LIMIT',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_GAS_PER_ENTRY',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_HISTORICAL_FLUSH_FLOOR',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_KEY_ARRAY',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_MAX_CALLDATA_BYTES',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_MAX_ENTRIES',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_OPS_SOCKET',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_PACK_HASH',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_REALTIME_FLUSH_QUOTA',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_SIGNER_CONCURRENCY',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_SIGNER_SOCKET',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_STATE_FILE',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_CHALLENGE_SOCKET',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION_GID',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_TICK_MS',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_TX_WAIT_MS',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_WRITER_LEASE_FILE',
    'CONET_VALIDATOR_DEPOSIT_REDEEM',
    'CONET_VALIDATOR_DEPOSIT_REDEEM_DEPLOY_BLOCK',
    'CONET_VALIDATOR_DEPOSIT_RPC_URL',
    'CONET_VALIDATOR_DRY_RUN',
    'CONET_VALIDATOR_REDEEM_LISTENER',
    'CONET_VDR_FIRST_BATCH_BUDGET_WEI',
    'NODE_SALE_SPLITTER_BASE',
    'RESIDENT_RUN_MS',
    # Kept conservatively. A production build (packaging/cl-payout-v2/build.sh) replaces src/chainAddresses.ts
    # with chainAddresses.build-source.ts, which does not read this name.
    'BEAMIO_OPERATOR_CONFIG',
])
# Names this unit sets itself. They are not copied from v1 and their v1 values are ignored.
UNIT_SET_KEYS = frozenset([
    'CONET_VALIDATOR_CL_REWARD_PAYOUT', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_STATE_FILE',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_WRITER_LEASE_FILE', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION_GID', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_CHALLENGE_SOCKET',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_DEPLOY_BLOCK', 'CONET_VALIDATOR_DEPOSIT_REDEEM',
    'CONET_VALIDATOR_CL_REWARD_PAYOUT_FRESH_START_B',
])
# r6.3.5: CONET_CLAIM_BOOT_ID is the boot identity of the present boot. The v1 unit gets it through %b because it
# sets ProcSubset=pid. The new unit does not set ProcSubset=pid and the daemon reads the kernel's boot_id, so the
# value is ignored: not copied, not checked, never printed. B7 refuses a unit that sets ProcSubset=pid.
V1_ONLY_IGNORED_ENV = frozenset(['CONET_CLAIM_BOOT_ID'])
# Daemon-read names that v1 Environment= may carry only after a reviewed tool revision. Empty at r6.3.
REVIEWED_V1_ENV_EXTRA = frozenset()
FORBIDDEN_ENV = ['CONET_VALIDATOR_CL_REWARD_PAYOUT_OPS_SOCKET', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_ALLOW_FRESH_STATE',
                 'CONET_VALIDATOR_CL_REWARD_PAYOUT_ALLOWLIST_FILE', 'CONET_VALIDATOR_CL_REWARD_PAYOUT_PACK_HASH',
                 'CONET_CL_GUARDIAN_DB_FILE', 'NODE_OPTIONS']
LISTENER_TOKENS = ['validatorDepositRedeemListener']
PROC_TOKENS = None  # set by validate_params: resident-entry.mjs and the v1 unit stem
SIGNER_CALL_TOKENS = ['signer_fenceClTicket', 'signer_getClPayment', 'signer_sendTransaction',
                      'sendSignerTx', 'sendClJobPayment', 'sendAuthenticatedClPayment']
# Environment names whose values must match the daemon's own format rules (clPaymentHttps.ts). Format only.
FORMAT_ENV = ['CONET_VALIDATOR_CL_PAYMENT_TLS_PORT', 'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_NAME',
              'CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_CERT_SHA256']
# Names copied from v1 Environment= into the new unit as explicit Environment= lines (r6.3).
COPY_KEYS = frozenset(REQUIRED_ENV + CRED_PATH_ENV + FORMAT_ENV + ['CONET_VALIDATOR_DEPOSIT_RPC_URL',
                                                                   'CONET_VALIDATOR_CL_REWARD_PAYOUT_KEY_ARRAY',
                                                                   'CONET_VALIDATOR_BEACON_REST_URL'])
# A value copied into the unit must not carry characters that systemd would expand or quote.
UNSAFE_VALUE_RE = re.compile(r'[\s"\'\\%$]|[^\x21-\x7e]')


def unsafe_value(v):
    """True when a value must not be written into a unit line (N1: printable ASCII only, minus quoting characters)."""
    return UNSAFE_VALUE_RE.search(v) is not None
APPROVAL_RE = re.compile(r'CL-R6-([PB])-([0-9]{8}T[0-9]{4}Z)')
DEPOSIT_KEY = 'CONET_VALIDATOR_DEPOSIT_RPC_URL'
KEY_ARRAY_KEY = 'CONET_VALIDATOR_CL_REWARD_PAYOUT_KEY_ARRAY'
BEACON_KEY = 'CONET_VALIDATOR_BEACON_REST_URL'
VALUE_ENV = FORMAT_ENV + [DEPOSIT_KEY, KEY_ARRAY_KEY, BEACON_KEY]
BEACON_PROBE_TIMEOUT = 10
# Test seams. Production leaves ROOTFS empty; the test suite replaces run(), run_to_file(), sleep() and _rpc().
ROOTFS = ''
CTX = {}
BUDGET = None
ROOT_OWNER = (0, 0)
P_CAP = {
    'P01': 30, 'P02': 60, 'P03': 60 + 60 + (MAX_UNITS // CHUNK) * 120, 'P04': 60, 'P05': 60 + 30,
    'P06': 60, 'P07': 90 + 90, 'P08': 60, 'P09': 30, 'P10': 6 * 30 + 30, 'P11': 12 * RPC_TIMEOUT, 'P12': BEACON_PROBE_TIMEOUT + 5,
}
B_CAP = {
    'B1': 240 + 120 + 30 + 60, 'B2': 600, 'B3': 120 + 120 + 120, 'B4': 2 * 420, 'B5': 60 + 300 + 300,
    'B6': 60, 'B7': 60, 'B8': 60 + 30, 'B9': 30, 'START': 120 + 240 + 20 + 30 + 60,
    'FENCE_STOP': 320, 'CLEANUP': 60 + 30,
}
P_BUDGET = sum(P_CAP.values())
B_BUDGET = P_BUDGET + sum(B_CAP.values())


class Halt(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.detail = {}


class Budget:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def take(self, cap):
        left = self.end - time.monotonic()
        if left <= 0:
            raise Halt('budget_exhausted')
        return min(cap, left)


def fs(path):
    return ROOTFS + path


def run(argv, cap, env=None, cwd=None, stdin=None):
    t = BUDGET.take(cap) if BUDGET is not None else cap
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'LANG': 'C'}
    if env:
        e.update(env)
    try:
        p = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=t, env=e, cwd=cwd, check=False)
    except subprocess.TimeoutExpired:
        return 124, b'', b''
    except OSError:
        return 127, b'', b''
    if len(p.stdout) > OUT_LIMIT:
        raise Halt('stdout_too_large')
    return p.returncode, p.stdout, p.stderr[:4096]


def run_to_file(argv, cap, path, env=None, cwd=None):
    """Full stdout goes to a file, never through a capture buffer, so no output can be cut short."""
    t = BUDGET.take(cap) if BUDGET is not None else cap
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'LANG': 'C'}
    if env:
        e.update(env)
    with open(path, 'wb') as fo:
        try:
            p = subprocess.run(argv, stdout=fo, stderr=subprocess.PIPE, timeout=t, env=e, cwd=cwd, check=False)
        except subprocess.TimeoutExpired:
            return 124
        except OSError:
            return 127
    return p.returncode


def sleep(seconds):
    time.sleep(seconds)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def tree_hash(root):
    lines = []
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for name in sorted(fn):
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            if _stat.S_ISLNK(st.st_mode):
                lines.append('L %s -> %s' % (rel, os.readlink(full)))
            elif _stat.S_ISREG(st.st_mode):
                lines.append('F %s %s %o' % (rel, sha256_file(full), _stat.S_IMODE(st.st_mode)))
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest()


def parse_kv(text):
    out = {}
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def sysctl_show(unit, props):
    rc, out, _ = run(['/usr/bin/systemctl', 'show', '--no-pager', '-p', ','.join(props), unit], 30)
    if rc != 0:
        raise Halt('systemctl_show_failed')
    return parse_kv(out.decode('utf-8', 'replace'))


def lstat_or_none(path):
    try:
        return os.lstat(fs(path))
    except FileNotFoundError:
        return None


def absent(path):
    """True only when the path is confirmed absent. Any other error is a failure, never absence."""
    try:
        os.lstat(fs(path))
        return False
    except FileNotFoundError:
        return True


def owner_name(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        raise Halt('owner_unknown')


def parse_environment_show(text):
    """Parses the value of `systemctl show -p Environment` into an ordered list of (name, value) pairs.
    Entries are separated by unquoted whitespace. Double or single quotes group a value, and a backslash escapes the
    next character. Each entry must hold '='. Any other form is an uncertain result (Halt). No value is printed."""
    entries = []
    if not text.strip():
        return entries
    buf, quote, have = [], None, False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote is None and ch.isspace():
            if have:
                entries.append(''.join(buf))
                buf, have = [], False
            i += 1
            continue
        if quote is None and ch in ('"', "'"):
            quote, have = ch, True
        elif quote == ch:
            quote = None
        elif ch == '\\' and quote != "'":
            if i + 1 >= n or text[i + 1] not in '\\"$`':
                raise Halt('v1_environment_unparseable')
            i += 1
            buf.append(text[i])
            have = True
        else:
            buf.append(ch)
            have = True
        i += 1
    if quote is not None:
        raise Halt('v1_environment_unparseable')
    if have:
        entries.append(''.join(buf))
    pairs = []
    for item in entries:
        if '=' not in item:
            raise Halt('v1_environment_unparseable')
        k, v = item.split('=', 1)
        if not k:
            raise Halt('v1_environment_unparseable')
        pairs.append((k, v))
    return pairs


def is_loopback_url(url):
    """True for an http URL whose host is 127.0.0.1 or ::1 and whose port is explicit."""
    if not isinstance(url, str):
        return False
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return False
    return u.scheme == 'http' and u.hostname in ('127.0.0.1', '::1') and port is not None and 1 <= port <= 65535


def _url_key(url):
    """Normalised parts: lowercase scheme and host, effective port, path without trailing slash, query, fragment."""
    u = urllib.parse.urlsplit(url)
    scheme = u.scheme.lower()
    port = u.port
    if port is None:
        port = {'http': 80, 'https': 443}.get(scheme)
    return scheme, (u.hostname or '').lower(), port, u.path.rstrip('/'), u.query, u.fragment


def url_mismatch_category(value, local):
    """None when the two URLs are equal after normalisation, else a category name. Values are never returned."""
    if not isinstance(value, str) or value == '':
        return 'missing'
    try:
        a = _url_key(value)
        b = _url_key(local)
    except ValueError:
        return 'unparseable'
    if a[0] != b[0]:
        return 'scheme_mismatch'
    if a[1] not in ('127.0.0.1', '::1'):
        return 'not_loopback'
    if a[1] != b[1]:
        return 'host_mismatch'
    if a[2] != b[2]:
        return 'port_mismatch'
    if a[3:] != b[3:]:
        return 'path_mismatch'
    return None


def check_values(fmt, p):
    """Boolean checks of values read in memory. Values are never printed or hashed."""
    if not is_loopback_url(p['local_rpc_url']):
        raise Halt('deposit_rpc_url_not_local_expected')
    category = url_mismatch_category(fmt.get(DEPOSIT_KEY, ''), p['local_rpc_url'])
    if category:
        raise Halt('deposit_rpc_url_' + category)
    if fmt.get(KEY_ARRAY_KEY, '') != p['key_array_expected']:
        raise Halt('key_array_not_expected')
    beacon = fmt.get(BEACON_KEY, '')
    if beacon:
        if not is_loopback_url(beacon):
            raise Halt('beacon_url_not_loopback')
        CTX['beacon_url'] = beacon
    else:
        CTX['beacon_url'] = p['local_beacon_url']
    return {'deposit_rpc_url_is_local': True, 'key_array_match': True, 'beacon_url_set_in_env': bool(beacon)}


def check_tls_formats(fmt):
    """Format only, against the daemon rules. Values are checked in memory, never printed or hashed."""
    port = fmt.get('CONET_VALIDATOR_CL_PAYMENT_TLS_PORT', '')
    if not re.fullmatch(r'[0-9]{4,5}', port) or not (1024 <= int(port) <= 65535):
        raise Halt('tls_port_format_invalid')
    name = fmt.get('CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_NAME', '')
    if not re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', name):
        raise Halt('tls_server_name_format_invalid')
    sha = fmt.get('CONET_VALIDATOR_CL_PAYMENT_TLS_SERVER_CERT_SHA256', '')
    if not re.fullmatch(r'[0-9a-f]{64}', sha):
        raise Halt('tls_server_cert_sha256_format_invalid')
    fmt.clear()
    return {'tls_port': 'format_ok', 'tls_server_name': 'format_ok', 'tls_server_cert_sha256': 'format_ok'}


def release_root(p):
    return p['releases_root'] + '/' + p['release_name']


# ---------- Stage P checks. A Halt(code) is FAIL with that code. Any other exception is FAIL (uncertain). ----------

def chk_v1_unit(p):
    props = sysctl_show(V1_UNIT, ['ActiveState', 'SubState', 'MainPID', 'UnitFileState', 'User', 'Group',
                                  'EnvironmentFiles', 'ExecStart'])
    mp = props.get('MainPID')
    if mp is None:
        raise Halt('v1_main_pid_unreadable')
    if mp != '0':
        raise Halt('v1_main_pid_nonzero')
    if props.get('ActiveState') not in ('inactive', 'failed'):
        raise Halt('v1_active_state')
    if props.get('UnitFileState') not in p['v1_unit_file_states_allowed']:
        raise Halt('v1_unit_file_state_not_allowed')
    if props.get('EnvironmentFiles', '').strip():
        raise Halt('v1_environment_file_present')
    m = re.search(r'argv\[\]=([^;]*)', props.get('ExecStart', ''))
    node = None
    if m:
        for tok in m.group(1).split():
            if tok.startswith('/') and os.path.basename(tok) == 'node':
                node = tok
                break
    if node is None:
        raise Halt('node_path_not_found')
    CTX['v1_user'] = props.get('User') or 'root'
    CTX['v1_group'] = props.get('Group') or CTX['v1_user']
    CTX['node'] = node
    return {'ActiveState': props.get('ActiveState'), 'SubState': props.get('SubState'),
            'EnvironmentFiles': 'none',
            'UnitFileState': props.get('UnitFileState'), 'MainPID': '0'}


def ancestor_pids():
    """This process and all of its ancestors (ppid chain, read from /proc/<pid>/stat, up to init).
    The argument JSON appears in the command lines of these processes, so they are excluded from the scan.
    Uncertain results (unreadable entries, a cycle, a chain longer than 64, or a daemon among the ancestors) are FAIL.
    A daemon among the ancestors would mean the tool runs under the daemon itself, which is refused."""
    found = []
    seen = set()
    pid = os.getpid()
    while pid > 1:
        if pid in seen:
            raise Halt('proc_ancestor_cycle')
        if len(found) >= 64:
            raise Halt('proc_ancestor_chain_too_long')
        seen.add(pid)
        found.append(pid)
        try:
            with open(fs('/proc/%d/stat' % pid), 'rb') as f:
                stat = f.read(4096).decode('utf-8', 'replace')
            with open(fs('/proc/%d/cmdline' % pid), 'rb') as f:
                cmd = f.read(65536).decode('utf-8', 'replace')
            pid = int(stat.rsplit(')', 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            raise Halt('proc_ancestor_unreadable')
        if any(t in cmd for t in ['resident-entry.mjs'] + LISTENER_TOKENS):
            raise Halt('proc_ancestor_is_daemon')
    return frozenset(found)


def _proc_cmdlines(tokens, exclude=frozenset()):
    """Yields (pid, cmdline) for processes whose cmdline holds a token. Excluded pids are skipped. Only a vanished
    process is skipped; an unreadable one is an uncertain result."""
    for name in os.listdir(fs('/proc')):
        if not name.isdigit() or int(name) in exclude:
            continue
        try:
            with open(fs('/proc/%s/cmdline' % name), 'rb') as f:
                cmd = f.read(65536).decode('utf-8', 'replace')
        except FileNotFoundError:
            continue
        except OSError:
            raise Halt('proc_cmdline_unreadable')
        if any(t in cmd for t in tokens):
            yield name, cmd


def chk_no_process(p):
    # Primary check: the v1 unit itself. The /proc scan below is a supplement.
    props = sysctl_show(V1_UNIT, ['MainPID', 'ActiveState'])
    mp = props.get('MainPID')
    if mp is None:
        raise Halt('v1_main_pid_unreadable')
    if mp != '0':
        raise Halt('v1_main_pid_nonzero')
    if props.get('ActiveState') in ('active', 'activating'):
        raise Halt('v1_unit_active_or_activating')
    hits = sum(1 for _ in _proc_cmdlines(PROC_TOKENS, ancestor_pids()))
    if hits:
        raise Halt('v1_or_listener_process_present')
    return {'matched_processes': 0}


# r6.3.2: template units (name contains "@.", e.g. "getty@.service") cannot be shown by systemctl show
# (systemd 259 rejects them and the whole batch fails). They are read with systemctl cat instead, and their
# dependency lines are matched against the two units under test. A "%" specifier in a dependency token is read
# as a wildcard, so a token that could name either unit counts as a referrer (fail closed).
TEMPLATE_RE = re.compile(r'[^@\s/]+@\.[^@\s/]+')
# r6.3.4: a unit other than the two under test is a referrer only through its forward properties (it names
# one of them). The reverse properties of other units (system.slice RequiredBy, for example) are not checked:
# every service implicitly requires system.slice, so they always list the v1 unit. The v1 unit itself is the
# opposite case: any reverse property that names another unit means something pulls it.
FORWARD_PULL_PROPS = frozenset(['Wants', 'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Upholds', 'OnFailure',
                                'OnSuccess', 'Triggers', 'Unit'])
REVERSE_PULL_PROPS = frozenset(['WantedBy', 'RequiredBy', 'RequisiteOf', 'BoundBy', 'UpheldBy', 'TriggeredBy',
                                'OnFailureOf', 'OnSuccessOf', 'ConsistsOf'])
SHOW_PULL_PROPS = 'Id,' + ','.join(sorted(FORWARD_PULL_PROPS | REVERSE_PULL_PROPS))
# in a template file, [Install] only matters through Also=: WantedBy=, RequiredBy= and UpheldBy= there say
# which target pulls the template, the opposite direction to the one checked here
INSTALL_PULL_KEYS = frozenset(['Also'])


def _unit_text_logical_lines(text):
    logical = []
    buf = None
    for raw in text.splitlines():
        piece = raw.strip()
        # r6.3.3: comment lines are dropped before continuation joining, as systemd does
        if piece[:1] in ('#', ';'):
            continue
        if buf is not None:
            piece = buf + ' ' + piece
            buf = None
        if piece.endswith('\\'):
            buf = piece[:-1].rstrip()
            continue
        logical.append(piece)
    if buf is not None:
        logical.append(buf)
    return logical


def _template_dep_tokens(text):
    section = None
    for line in _unit_text_logical_lines(text):
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].strip()
            continue
        if not line or line[0] in '#;' or '=' not in line:
            continue
        key, value = line.split('=', 1)
        key = key.strip()
        if section == 'Install':
            wanted = INSTALL_PULL_KEYS
        else:
            wanted = FORWARD_PULL_PROPS
        if key not in wanted:
            continue
        for tok in re.split(r'[\s,]+', value.strip()):
            # r6.3.3: quotes around a token are removed before matching (systemd unquotes dependency words)
            tok = tok.strip('\'"').lstrip('-!').strip('\'"')
            if tok:
                yield tok


def _block_referrers(kv):
    is_v1 = kv.get('Id') == V1_UNIT
    hits = 0
    for k, v in kv.items():
        if k == 'Id':
            continue
        toks = [t for t in re.split(r'[\s,]+', v) if t]
        if is_v1:
            if k in REVERSE_PULL_PROPS:
                if any(t != V1_UNIT for t in toks):
                    hits += 1
                continue
            targets = (NEW_UNIT,)
        else:
            targets = (V1_UNIT, NEW_UNIT)
        if k in FORWARD_PULL_PROPS and any(t in targets for t in toks):
            hits += 1
    return hits


def _token_may_name(token, unit):
    if '%' not in token:
        return token == unit
    parts = re.split(r'%[A-Za-z%]', token)
    return re.fullmatch('.*'.join(re.escape(x) for x in parts), unit) is not None


def _template_referrers(text):
    hits = 0
    for tok in _template_dep_tokens(text):
        for unit in (V1_UNIT, NEW_UNIT):
            if _token_may_name(tok, unit):
                hits += 1
    return hits


def chk_no_puller(p):
    rc, out, _ = run(['/usr/bin/systemctl', 'list-unit-files', '--all', '--plain', '--no-legend', '--no-pager'], 60)
    if rc != 0:
        raise Halt('unit_universe_unreadable')
    rc2, out2, _ = run(['/usr/bin/systemctl', 'list-units', '--all', '--plain', '--no-legend', '--no-pager'], 60)
    if rc2 != 0:
        raise Halt('unit_universe_unreadable')
    names = set()
    for blob in (out, out2):
        for line in blob.decode('utf-8', 'strict').splitlines():
            tok = [x for x in line.split() if x not in ('\u25cf', '*')]
            if tok:
                names.add(tok[0])
    if len(names) > MAX_UNITS:
        raise Halt('universe_too_large')
    if V1_UNIT not in names:
        raise Halt('v1_unit_not_listed')
    if NEW_UNIT in names:
        raise Halt('new_unit_already_exists')
    listed = sorted(names)
    templates = [n for n in listed if TEMPLATE_RE.fullmatch(n)]
    plain = [n for n in listed if not TEMPLATE_RE.fullmatch(n)]
    referrers = 0
    shown = 0
    batch_retries = 0
    for i in range(0, len(plain), CHUNK):
        batch = plain[i:i + CHUNK]
        rc3, out3, _ = run(['/usr/bin/systemctl', 'show', '--no-pager', '-p', SHOW_PULL_PROPS, '--'] + batch, 120)
        if rc3 != 0:
            # a failed batch is retried one name at a time; a name that still cannot be shown fails the check
            batch_retries += 1
            parts = []
            for n in batch:
                rc4, out4, _ = run(['/usr/bin/systemctl', 'show', '--no-pager', '-p', SHOW_PULL_PROPS, '--', n], 60)
                if rc4 != 0:
                    raise Halt('unit_show_failed')
                parts.append(out4.decode('utf-8', 'strict'))
            text3 = '\n\n'.join(parts)
        else:
            text3 = out3.decode('utf-8', 'strict')
        for block in text3.split('\n\n'):
            if not block.strip():
                continue
            kv = parse_kv(block)
            shown += 1
            referrers += _block_referrers(kv)
    if shown != len(plain):
        raise Halt('unit_show_incomplete')
    for n in templates:
        rc5, out5, _ = run(['/usr/bin/systemctl', 'cat', '--no-pager', '--', n], 30)
        if rc5 != 0:
            raise Halt('template_unreadable')
        referrers += _template_referrers(out5.decode('utf-8', 'strict'))
    if referrers:
        raise Halt('referrer_found')
    return {'units_seen': len(listed), 'units_shown': shown, 'templates_checked': len(templates),
            'batch_retries': batch_retries, 'referrers': 0}


def chk_listener_switch(p):
    seen = 0
    for name, _cmd in _proc_cmdlines(LISTENER_TOKENS, ancestor_pids()):
        seen += 1
        try:
            with open(fs('/proc/%s/environ' % name), 'rb') as f:
                env = dict(x.split('=', 1) for x in f.read(262144).decode('utf-8', 'replace').split('\0') if '=' in x)
        except OSError:
            raise Halt('listener_environ_unreadable')
        if env.get('CONET_VALIDATOR_CL_REWARD_PAYOUT') != '0':
            raise Halt('listener_payout_switch_not_zero')
    return {'listener_processes': seen}


KEY_CRED_LABEL = {'CONET_VALIDATOR_CL_PAYMENT_TLS_KEY': 'key',
                  'CONET_VALIDATOR_CL_PAYMENT_REQUEST_KEY': 'request_key'}
TLS_CRED_LABEL = {'CONET_VALIDATOR_CL_PAYMENT_TLS_CA': 'ca', 'CONET_VALIDATOR_CL_PAYMENT_TLS_CERT': 'cert'}


def v1_identity():
    """uid, primary gid and supplementary groups of the v1 service user (CTX['v1_user'])."""
    user = CTX.get('v1_user') or 'root'
    try:
        pw = pwd.getpwnam(user)
        groups = set(os.getgrouplist(user, pw.pw_gid))
    except (KeyError, OSError, OverflowError):
        raise Halt('v1_user_unknown')
    return pw.pw_uid, pw.pw_gid, groups


def check_private_key_file(path, v1, label):
    """Mirrors the daemon readPrivateKey (x402sdk 3a223cd8, clPaymentHttps.ts): O_NOFOLLOW open, then fstat must be
    a regular file owned by the service user, nlink 1, no group or other bits, size 1..65536. Returns lstat."""
    try:
        st = os.lstat(path)
    except OSError:
        raise Halt('credential_path_unavailable')
    if _stat.S_ISLNK(st.st_mode):
        raise Halt(label + '_symlink_refused')
    if not _stat.S_ISREG(st.st_mode):
        raise Halt(label + '_not_regular_file')
    if st.st_uid != v1[0]:
        raise Halt(label + '_owner_not_v1_user')
    if st.st_nlink != 1:
        raise Halt(label + '_nlink_not_one')
    if st.st_mode & 0o077:
        raise Halt(label + '_mode_group_or_world')
    if not (1 <= st.st_size <= 65536):
        raise Halt(label + '_size_out_of_range')
    return st


def _readable_by(st, v1):
    uid, gid, groups = v1
    if uid == 0:
        return True
    mode = _stat.S_IMODE(st.st_mode)
    if st.st_uid == uid:
        return bool(mode & 0o400)
    if st.st_gid == gid or st.st_gid in groups:
        return bool(mode & 0o040)
    return bool(mode & 0o004)


def check_tls_material_file(path, v1, label):
    """Mirrors the daemon: readFileSync(ca/cert) follows links and applies no owner or mode rule. The service
    user must be able to read a non-empty regular file. Returns stat."""
    try:
        st = os.stat(path)
    except OSError:
        raise Halt('credential_path_unavailable')
    if not _stat.S_ISREG(st.st_mode):
        raise Halt(label + '_not_regular_file')
    if st.st_size == 0:
        raise Halt(label + '_empty')
    if not _readable_by(st, v1):
        raise Halt(label + '_not_readable_by_v1_user')
    return st


def chk_v1_env_and_credentials(p):
    """r6.3: the v1 configuration is read from its effective Environment= (systemctl show), not from a file.
    Only whitelisted names keep their values in memory. UNIT_SET names are skipped. Values are never printed."""
    rc, out, _ = run(['/usr/bin/systemctl', 'show', '--no-pager', '-p', 'Environment', V1_UNIT], 30)
    if rc != 0:
        raise Halt('v1_environment_unreadable')
    text = out.decode('utf-8', 'strict')
    line = ''
    for ln in text.splitlines():
        if ln.startswith('Environment='):
            line = ln[len('Environment='):]
    pairs = parse_environment_show(line)
    env = {}
    for k, v in pairs:
        env[k] = v
    names = set(env)
    missing = [n for n in REQUIRED_ENV if n not in names]
    if missing:
        raise Halt('v1_required_env_name_missing')
    if [n for n in FORBIDDEN_ENV if n in names]:
        raise Halt('forbidden_env_name_present')
    sock = lstat_or_none(p['signer_socket'])
    if sock is None or not _stat.S_ISSOCK(sock.st_mode):
        raise Halt('signer_socket_unavailable')
    if env['CONET_VALIDATOR_CL_REWARD_PAYOUT_SIGNER_SOCKET'] != p['signer_socket']:
        raise Halt('signer_socket_env_mismatch')
    unreviewed = sorted((names & DAEMON_READ_KEYS) - COPY_KEYS - UNIT_SET_KEYS - V1_ONLY_IGNORED_ENV
                        - REVIEWED_V1_ENV_EXTRA)
    if unreviewed:
        CTX['p05b_names'] = ','.join(unreviewed)
        raise Halt('v1_env_daemon_key_not_reviewed')
    whitelist = {k: env[k] for k in sorted(names) if k in COPY_KEYS}
    for _v in whitelist.values():
        if unsafe_value(_v):
            raise Halt('v1_copy_value_unsafe')
    CTX['copy_env'] = whitelist
    unit_set_skipped = sorted(names & UNIT_SET_KEYS)
    other_names = sorted(names - COPY_KEYS - UNIT_SET_KEYS)
    fmt = {k: v for k, v in whitelist.items() if k in VALUE_ENV}
    cred = {k: whitelist.get(k, '') for k in CRED_PATH_ENV}
    facts = {'v1_env_names_total': len(names), 'copied_names': len(whitelist),
             'unit_set_names_skipped': len(unit_set_skipped), 'other_names_not_copied': len(other_names),
             'required_names_present': len(REQUIRED_ENV), 'forbidden_names_present': 0,
             'p05b_unreviewed_names': 0, 'signer_socket': 'present', 'signer_socket_env_match': True}
    facts.update(check_values(fmt, p))
    facts.update(check_tls_formats(fmt))
    v1 = v1_identity()
    for k in CRED_PATH_ENV:
        if k not in whitelist:
            raise Halt('credential_value_not_in_env')
        val = cred.get(k)
        if not val.startswith('/'):
            raise Halt('credential_not_absolute_path')
        if k in KEY_CRED_LABEL:
            st = check_private_key_file(fs(val), v1, KEY_CRED_LABEL[k])
        else:
            st = check_tls_material_file(fs(val), v1, TLS_CRED_LABEL[k])
        facts['cred_' + k] = {'absolute_path': True, 'owner': owner_name(st.st_uid),
                              'mode': oct(_stat.S_IMODE(st.st_mode))}
    if cred.get('CONET_VALIDATOR_CL_PAYMENT_TLS_KEY') == cred.get('CONET_VALIDATOR_CL_PAYMENT_REQUEST_KEY'):
        raise Halt('credential_key_and_request_key_identical')
    env.clear()
    cred.clear()
    fmt.clear()
    return facts


def chk_state_mount(p):
    parent = p['state_dir']
    while not os.path.exists(fs(parent)):
        parent = os.path.dirname(parent)
    rc, out, _ = run(['/usr/bin/findmnt', '-T', fs(parent), '-n', '-o', 'SOURCE,FSTYPE'], 30)
    if rc != 0:
        raise Halt('state_mount_unknown')
    parts = out.decode('utf-8', 'strict').split()
    if len(parts) < 2:
        raise Halt('state_mount_unknown')
    source, fstype = parts[0], parts[1]
    if fstype.lower() in ('crypto_luks', 'crypt', 'zfs', 'fuse', 'nfs', 'cifs'):
        raise Halt('state_mount_not_local_plain')
    if source.startswith('/dev/'):
        rc2, out2, _ = run(['/usr/bin/lsblk', '-s', '-n', '-o', 'TYPE', source], 30)
        if rc2 != 0:
            raise Halt('state_mount_unknown')
        if 'crypt' in out2.decode('utf-8', 'strict').split():
            raise Halt('state_mount_encrypted')
    return {'mount_source_type': fstype}


def chk_github(p):
    """P07: the daemon branch head and the tool repository head, both read from GitHub (ls-remote)."""
    env = {'GIT_TERMINAL_PROMPT': '0'}
    rc, out, _ = run(['/usr/bin/git', 'ls-remote', DAEMON_REPO_URL, 'refs/heads/' + DAEMON_BRANCH], 90, env=env)
    if rc != 0:
        raise Halt('github_daemon_ls_remote_failed')
    lines = [x for x in out.decode('utf-8', 'strict').splitlines() if x.strip()]
    if len(lines) != 1 or lines[0].split()[0] != EXPECTED_COMMIT:
        raise Halt('github_daemon_head_not_expected_commit')
    tool_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rc2, head, _ = run(['/usr/bin/git', '-C', tool_root, 'rev-parse', 'HEAD'], 30)
    if rc2 != 0:
        raise Halt('tool_head_unreadable')
    rc3, out3, _ = run(['/usr/bin/git', 'ls-remote', TOOL_REPO_URL, 'refs/heads/' + TOOL_BRANCH], 90, env=env)
    if rc3 != 0:
        raise Halt('github_tool_ls_remote_failed')
    tlines = [x for x in out3.decode('utf-8', 'strict').splitlines() if x.strip()]
    if len(tlines) != 1 or tlines[0].split()[0] != head.decode('utf-8', 'strict').strip():
        raise Halt('github_tool_head_differs_from_clone')
    return {'daemon_head_matches_commit': True, 'tool_head_matches_clone': True}


def stop_dir_of(p):
    """r6.3: the stop directory is created by stage B and holds projection, lease and challenge socket."""
    return os.path.dirname(p['projection_file'])


def chk_absent_paths(p):
    state_dir = p['state_dir']
    state_file = p['state_file']
    fence = p['projection_file'] + '.fence'
    lockdir = state_dir + '/.' + os.path.basename(state_file) + '.claim-writer-lock'
    stop_dir = stop_dir_of(p)
    listed = [stop_dir, state_dir, state_file, state_file + '.stop-audit.jsonl', state_file + '.unresolved.jsonl',
              p['projection_file'], fence, lockdir, p['lease_file'], release_root(p), UNIT_PATH, DROPIN,
              '/usr/lib/systemd/system/' + NEW_UNIT, '/run/systemd/system/' + NEW_UNIT, p['challenge_socket']]
    for path in listed:
        if not absent(path):
            raise Halt('path_must_be_absent')
    if release_root(p) in p['excluded_release_names']:
        raise Halt('release_name_excluded')
    return {'checked': len(listed)}


def chk_parent_dirs(p):
    st = lstat_or_none(os.path.dirname(stop_dir_of(p)))
    if st is None or not _stat.S_ISDIR(st.st_mode):
        raise Halt('stop_dir_parent_missing')
    st = lstat_or_none(os.path.dirname(p['state_dir']))
    if st is None or not _stat.S_ISDIR(st.st_mode):
        raise Halt('state_parent_missing')
    st = lstat_or_none(p['releases_root'])
    if st is None or not _stat.S_ISDIR(st.st_mode):
        raise Halt('releases_root_missing')
    return {'parents': 'present'}


def chk_tools(p):
    versions = {}
    node = CTX['node']
    if not os.access(fs(node), os.X_OK):
        raise Halt('node_not_executable')
    for name, argv in (('node', [node, '--version']), ('flock', ['/usr/bin/flock', '--version']),
                       ('sha256sum', ['/usr/bin/sha256sum', '--version']), ('git', ['/usr/bin/git', '--version']),
                       ('runuser', ['/usr/sbin/runuser', '--version']), ('findmnt', ['/usr/bin/findmnt', '--version'])):
        rc, out, _ = run(argv, 30)
        if rc != 0:
            raise Halt('tool_missing_%s' % name)
        versions[name] = out.decode('utf-8', 'replace').strip().splitlines()[0][:80] if out else ''
    npm = os.path.join(os.path.dirname(node), 'npm')
    if not os.access(fs(npm), os.X_OK):
        raise Halt('npm_missing_next_to_node')
    CTX['npm'] = npm
    return versions


def _rpc(url, method, params):
    body = _json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
    req = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json'}, method='POST')
    with urllib.request.urlopen(req, timeout=RPC_TIMEOUT) as r:
        data = _json.loads(r.read(1048576).decode('utf-8', 'strict'))
    if 'error' in data or 'result' not in data:
        raise Halt('rpc_error')
    return data['result']


def _chain_check(url, p):
    if int(_rpc(url, 'eth_chainId', []), 16) != CHAIN_ID:
        raise Halt('chain_id_mismatch')
    try:
        head = int(_rpc(url, 'eth_blockNumber', []), 16)
    except (TypeError, ValueError):
        raise Halt('head_unreadable')
    code = _rpc(url, 'eth_getCode', [VDR, hex(head)])
    if not isinstance(code, str) or code in ('', '0x', '0x0'):
        raise Halt('vdr_code_empty')
    try:
        raw_code = bytes.fromhex(code[2:])
    except ValueError:
        raise Halt('vdr_code_not_hex')
    digest = hashlib.sha256(raw_code).hexdigest()
    if not p['vdr_code_sha256_expected'] or digest != p['vdr_code_sha256_expected']:
        raise Halt('vdr_code_hash_mismatch')
    slot = _rpc(url, 'eth_getStorageAt', [VDR, IMPL_SLOT, hex(head)])
    if not isinstance(slot, str) or not re.fullmatch(r'0x[0-9a-fA-F]{64}', slot):
        raise Halt('impl_slot_unreadable')
    impl = '0x' + slot[-40:].lower()
    if impl != '0x' + p['vdr_impl_expected'].lower():
        raise Halt('vdr_impl_mismatch')
    return {'block': head, 'code_bytes_sha256': digest, 'impl': impl}


P11_CATEGORY = {'chain_id_mismatch': 'chain_id', 'vdr_code_empty': 'code_hash', 'vdr_code_not_hex': 'code_hash',
                'vdr_code_hash_mismatch': 'code_hash', 'impl_slot_unreadable': 'impl', 'vdr_impl_mismatch': 'impl',
                'head_unreadable': 'head'}


def p11_category(exc):
    """Failure class of one source. Transport and RPC errors, and any unexpected error, are 'unreachable'."""
    if isinstance(exc, Halt):
        return P11_CATEGORY.get(exc.code, 'unreachable')
    return 'unreachable'


def chk_chain(p):
    """P11: the local node first. A valid local result is used as it is. The public endpoints are tried in order
    only when the local query fails or does not verify. Only the failure category of each source is recorded."""
    sources = [('local', p['local_rpc_url']), ('rpc1', RPC_PRIMARY), ('publicrpc', RPC_BACKUP)]
    categories = {}
    for source, url in sources:
        try:
            res = _chain_check(url, p)
        except Exception as exc:
            categories[source] = p11_category(exc)
            continue
        out = {'rpc_source': source, 'chain_id': CHAIN_ID}
        out.update(res)
        out['failed_sources'] = list(categories)
        out['local_failure_category'] = categories.get('local')
        out['hash_basis'] = 'sha256_of_getCode_bytes_not_keccak'
        return out
    halt = Halt('chain_all_sources_failed')
    halt.detail = {'source_categories': dict(categories)}
    raise halt


def _beacon_get(url):
    """One GET with no proxy. Returns (status, body bytes). Test seam for the beacon probe."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, method='GET'), timeout=BEACON_PROBE_TIMEOUT) as r:
        return r.status, r.read(65536)


def chk_beacon(p):
    """P12: one read-only GET of the version endpoint at the effective beacon address. Output is a boolean and
    the elapsed time only. The response body is read, parsed and dropped."""
    url = CTX.get('beacon_url') or p['local_beacon_url']
    if not is_loopback_url(url):
        raise Halt('beacon_url_not_loopback')
    started = time.monotonic()
    try:
        status, body = _beacon_get(url.rstrip('/') + '/eth/v1/node/version')
        _json.loads(body.decode('utf-8', 'strict'))
        ok = status == 200
    except Exception:
        ok = False
    elapsed = int((time.monotonic() - started) * 1000)
    if not ok:
        raise Halt('beacon_probe_failed')
    return {'beacon_probe': True, 'elapsed_ms': elapsed}


P_CHECKS = [
    ('P01', 'v1 unit state', 'P01', chk_v1_unit), ('P02', 'no v1 or listener process', 'P02', chk_no_process),
    ('P03', 'no unit pulls v1 or new unit', 'P03', chk_no_puller),
    ('P04', 'listener payout switch is 0', 'P04', chk_listener_switch),
    ('P05', 'v1 env names and credential paths', 'P05', chk_v1_env_and_credentials),
    ('P06', 'state dir mount is local plain', 'P06', chk_state_mount),
    ('P07', 'GitHub: daemon head and tool head', 'P07', chk_github),
    ('P08', 'new paths absent', 'P08', chk_absent_paths),
    ('P09', 'parent directories present', 'P09', chk_parent_dirs),
    ('P10', 'runtime tools present', 'P10', chk_tools),
    ('P11', 'chain read-only check, local node first', 'P11', chk_chain),
    ('P12', 'beacon read-only probe', 'P12', chk_beacon),
]


def validate_params(raw):
    if not isinstance(raw, dict) or set(raw) != PARAM_KEYS:
        raise Halt('params_keys_invalid')
    if raw['stage'] not in ('P', 'B'):
        raise Halt('params_stage_invalid')
    if not re.fullmatch(r'cl-fresh-[0-9a-f]{8}', str(raw['release_name'])):
        raise Halt('params_release_name_invalid')
    if not isinstance(raw['excluded_release_names'], list) or not all(isinstance(x, str) for x in raw['excluded_release_names']):
        raise Halt('params_excluded_names_invalid')
    gid = raw['projection_gid']
    if not isinstance(gid, int) or isinstance(gid, bool) or gid < 1:
        raise Halt('params_projection_gid_invalid')
    for k in ('releases_root', 'state_dir', 'state_file', 'lease_file', 'projection_file', 'challenge_socket',
              'signer_socket'):
        v = raw[k]
        if not isinstance(v, str) or not v.startswith('/') or '..' in v.split('/') or '\n' in v or len(v) > 255:
            raise Halt('params_path_invalid')
    check_approval(raw)
    if not is_loopback_url(raw['local_rpc_url']) or not is_loopback_url(raw['local_beacon_url']):
        raise Halt('params_local_endpoint_not_loopback')
    if not isinstance(raw['key_array_expected'], str) or not raw['key_array_expected']:
        raise Halt('params_key_array_invalid')
    if not raw['state_file'].startswith(raw['state_dir'] + '/'):
        raise Halt('params_state_file_outside_state_dir')
    stop_dir = os.path.dirname(raw['projection_file'])
    if os.path.dirname(raw['lease_file']) != stop_dir or os.path.dirname(raw['challenge_socket']) != stop_dir:
        raise Halt('params_stop_dir_mismatch')
    sd = raw['state_dir']
    if stop_dir == sd or sd.startswith(stop_dir + '/') or stop_dir.startswith(sd + '/'):
        raise Halt('params_stop_dir_overlaps_state_dir')
    if not isinstance(raw['v1_unit_file_states_allowed'], list) or not raw['v1_unit_file_states_allowed']:
        raise Halt('params_unit_states_invalid')
    if raw['vdr_code_sha256_expected'] is not None and not re.fullmatch(r'[0-9a-f]{64}', raw['vdr_code_sha256_expected']):
        raise Halt('params_code_hash_invalid')
    if not isinstance(raw['vdr_impl_expected'], str) or not re.fullmatch(r'(0x)?[0-9a-fA-F]{40}', raw['vdr_impl_expected']):
        raise Halt('params_impl_invalid')
    v1 = raw['v1_unit']
    if not isinstance(v1, str) or not re.fullmatch(r'[A-Za-z0-9@._-]{1,128}\.service', v1) or v1 == NEW_UNIT:
        raise Halt('params_v1_unit_invalid')
    br = raw['daemon_branch']
    if not isinstance(br, str) or not re.fullmatch(r'[A-Za-z0-9._/-]{1,200}', br) or '..' in br or br.startswith('/'):
        raise Halt('params_daemon_branch_invalid')
    global V1_UNIT, PROC_TOKENS, DAEMON_BRANCH
    V1_UNIT = v1
    PROC_TOKENS = ['resident-entry.mjs', v1[:-len('.service')]]
    DAEMON_BRANCH = br
    return raw


def check_approval(raw):
    """approval_ref must be CL-R6-P-<UTC> for stage P or CL-R6-B-<UTC> for stage B (UTC YYYYMMDDTHHMMZ)."""
    ref = raw.get('approval_ref')
    m = APPROVAL_RE.fullmatch(ref) if isinstance(ref, str) else None
    if not m:
        raise Halt('params_approval_ref_invalid')
    try:
        time.strptime(m.group(2), '%Y%m%dT%H%MZ')
    except ValueError:
        raise Halt('params_approval_ref_invalid')
    if m.group(1) != raw['stage']:
        raise Halt('params_approval_stage_mismatch')


def params_binding(raw):
    """Hash of the parameters that must match between the stage P receipt and stage B."""
    keep = {k: v for k, v in raw.items() if k not in BINDING_EXCLUDED}
    return hashlib.sha256(_json.dumps(keep, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def as_user(user, argv, home):
    """Run argv as user with HOME forced to home.

    runuser resets HOME from passwd; prefix /usr/bin/env HOME=… so npm/git
    use the release directory even when the service user has no usable home.
    """
    return ['/usr/sbin/runuser', '-u', user, '--', '/usr/bin/env', 'HOME=' + home] + argv


# A step runs only when every step it depends on PASSED; otherwise it is recorded as SKIPPED with the reason.
P_DEPS = {'P03': ('P01',), 'P04': ('P01',), 'P05': ('P01',), 'P12': ('P05',)}
# A FAIL here ends the stage at once: the v1 unit or its process may still be running. Any other FAIL lets the
# independent checks run, so one receipt lists every obstacle. The verdict is still FAIL if any step failed.
P_STOP_ON_FAIL = frozenset(['P01', 'P02'])


def stage_p(p, steps):
    facts = {}
    results = {}
    stopped_after = None
    for sid, name, cap_key, fn in P_CHECKS:
        if stopped_after is not None:
            steps.append({'id': sid, 'name': name, 'result': 'SKIPPED', 'reason': 'stopped_after_' + stopped_after})
            results[sid] = 'SKIPPED'
            continue
        blocked = [d for d in P_DEPS.get(sid, ()) if results.get(d) != 'PASS']
        if blocked:
            d = blocked[0]
            steps.append({'id': sid, 'name': name, 'result': 'SKIPPED',
                          'reason': 'depends_on_%s_%s' % (d, results.get(d, 'NOT_RUN'))})
            results[sid] = 'SKIPPED'
            continue
        try:
            if BUDGET is not None and BUDGET.end - time.monotonic() <= 0:
                raise Halt('budget_exhausted')
            facts[sid] = fn(p)
            results[sid] = 'PASS'
            steps.append({'id': sid, 'name': name, 'result': 'PASS'})
            continue
        except Halt as h:
            entry = {'id': sid, 'name': name, 'result': 'FAIL', 'reason': h.code}
            if h.code == 'v1_env_daemon_key_not_reviewed':
                entry['key_names'] = CTX.get('p05b_names', '')
            entry.update(getattr(h, 'detail', None) or {})
            code = h.code
        except Exception as exc:  # any unexpected error is an uncertain result: FAIL, type name only
            entry = {'id': sid, 'name': name, 'result': 'FAIL', 'reason': 'uncertain_%s' % type(exc).__name__}
            code = None
        results[sid] = 'FAIL'
        steps.append(entry)
        if sid in P_STOP_ON_FAIL or code == 'budget_exhausted':
            stopped_after = sid
    ok = all(results.get(sid) == 'PASS' for sid, _n, _k, _f in P_CHECKS)
    return facts, ok


def write_exclusive(path, data, mode, uid, gid):
    fd = os.open(fs(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def stage_b(p, steps, facts):
    """Installs and starts the unit. A Halt stops in place; the one-shot drop-in is removed by the caller."""
    import pwd
    import grp
    user, group = CTX['v1_user'], CTX['v1_group']
    uid = pwd.getpwnam(user).pw_uid if user != 'root' else 0
    gid = grp.getgrnam(group).gr_gid if group != 'root' else 0
    rroot = release_root(p)
    src = rroot + '/src'
    pkg_src = src + '/' + PKG_REL
    home = fs(rroot)
    env_home = {'HOME': home}
    # B1: clone the daemon repository and check out the frozen commit
    os.mkdir(fs(rroot), 0o750)
    os.chown(fs(rroot), uid, gid)
    rc, _, _ = run(as_user(user, ['/usr/bin/git', 'clone', '--no-checkout', '--branch', DAEMON_BRANCH,
                                  DAEMON_REPO_URL, fs(src)], home), 240,
                   env={'GIT_TERMINAL_PROMPT': '0', 'HOME': home})
    if rc != 0:
        raise Halt('B1_clone_failed')
    rc, _, _ = run(as_user(user, ['/usr/bin/git', '-C', fs(src), 'checkout', '--detach', EXPECTED_COMMIT], home),
                   120, env=env_home)
    rc2, head, _ = run(as_user(user, ['/usr/bin/git', '-C', fs(src), 'rev-parse', 'HEAD'], home), 30, env=env_home)
    if rc != 0 or head.decode().strip() != EXPECTED_COMMIT:
        raise Halt('B1_head_mismatch')
    rc3, dirty, _ = run(as_user(user, ['/usr/bin/git', '-C', fs(src), 'status', '--porcelain'], home), 60, env=env_home)
    if rc3 != 0 or dirty.strip():
        raise Halt('B1_worktree_dirty')
    steps.append({'id': 'B1', 'name': 'clone at frozen commit', 'result': 'PASS'})
    # B2: clean dependency tree from the lock file
    nm_src = rroot + '/nm-src'
    os.mkdir(fs(nm_src), 0o750)
    os.chown(fs(nm_src), uid, gid)
    for f in ('package.json', 'package-lock.json'):
        shutil.copy(fs(src + '/' + f), fs(nm_src + '/' + f))
        os.chown(fs(nm_src + '/' + f), uid, gid)
    rc, _, _ = run(as_user(user, [CTX['npm'], 'ci', '--ignore-scripts', '--no-audit', '--no-fund',
                                  '--cache', fs(rroot + '/npm-cache')], home), 600,
                   env={'HOME': home, 'PATH': os.path.dirname(CTX['node']) + ':/usr/bin:/bin'}, cwd=fs(nm_src))
    if rc != 0:
        raise Halt('B2_npm_ci_failed')
    steps.append({'id': 'B2', 'name': 'npm ci from lock file', 'result': 'PASS'})
    # B3: frozen-source check on a full archive written to a file (no capture buffer), extracted, then checked
    export = rroot + '/export'
    archive = rroot + '/frozen.tar'
    os.mkdir(fs(export), 0o750)
    os.chown(fs(export), uid, gid)
    rc, _, _ = run(as_user(user, ['/usr/bin/git', '-C', fs(src), 'archive', '--output', fs(archive), EXPECTED_COMMIT],
                           home), 120, env=env_home)
    if rc != 0:
        raise Halt('B3_archive_failed')
    # Extract as the service user. --no-same-owner so root-owned archive members do not stay root;
    # modes from git archive are kept (no --no-same-permissions): they are already safe for a v1 tree.
    rc, _, _ = run(as_user(user, ['/usr/bin/tar', '-x', '--no-same-owner', '-f', fs(archive), '-C', fs(export)],
                           home), 120)
    if rc != 0:
        raise Halt('B3_extract_failed')
    gate_log = rroot + '/frozen-gate.log'
    rc = run_to_file(as_user(user, [CTX['node'], fs(export + '/' + GATE_REL), fs(export), '--work',
                                    fs(rroot + '/frozen-work')], home), 120, fs(gate_log))
    with open(fs(gate_log), 'rb') as f:
        gate_out = f.read()
    stripped = gate_out.rstrip()
    last_line = stripped.rsplit(b'\n', 1)[-1] if stripped else b''
    if rc != 0 or last_line != b'[frozen-source-check] RESULT: PASS':
        raise Halt('B3_frozen_source_check_not_pass')
    steps.append({'id': 'B3', 'name': 'frozen-source QA check PASS', 'result': 'PASS'})
    # B4: build twice from the same clone; output and build logs go to files
    outs = []
    for tag in ('out1', 'out2'):
        out_dir = rroot + '/' + tag
        os.mkdir(fs(out_dir), 0o750)
        os.chown(fs(out_dir), uid, gid)
        log = rroot + '/build-' + tag + '.log'
        rc = run_to_file(as_user(user, ['/bin/bash', PKG_REL + '/build.sh'], home), 420, fs(log),
                         env={'HOME': home, 'OUT': fs(out_dir), 'NM': fs(nm_src + '/node_modules'),
                              'VERIFY_NWS': '1', 'PATH': os.path.dirname(CTX['node']) + ':/usr/bin:/bin'},
                         cwd=fs(src))
        with open(fs(log), 'rb') as f:
            text = f.read()
        if rc != 0 or b'REPRODUCED:' not in text:
            raise Halt('B4_build_not_reproduced_%s' % tag)
        outs.append(out_dir + '/cl-payout-v2')
    if tree_hash(fs(outs[0])) != tree_hash(fs(outs[1])):
        raise Halt('B4_two_builds_differ')
    steps.append({'id': 'B4', 'name': 'build twice, trees equal', 'result': 'PASS'})
    # B5: promote the built package; dependencies move beside it so runtime module resolution finds them.
    # Ownership must match the unit User=/Group= (WorkingDirectory + ExecStartPre sha256sum run as that user).
    pkg = rroot + '/cl-payout-v2'
    shutil.copytree(fs(outs[0]), fs(pkg), symlinks=True)
    facts['package_tree_sha256'] = tree_hash(fs(pkg))
    os.rename(fs(nm_src + '/node_modules'), fs(pkg + '/node_modules'))
    shutil.copy(fs(src + '/' + MANIFEST_REL), fs(pkg + '/MANIFEST.expected.sha256'))
    pkg_fs = fs(pkg)
    os.lchown(pkg_fs, uid, gid)
    for dirpath, dirnames, filenames in os.walk(pkg_fs, followlinks=False):
        for name in dirnames:
            os.lchown(os.path.join(dirpath, name), uid, gid)
        for name in filenames:
            os.lchown(os.path.join(dirpath, name), uid, gid)
    rc, _, _ = run(['/usr/bin/sha256sum', '-c', '--quiet', 'MANIFEST.expected.sha256'], 300, cwd=fs(pkg))
    if rc != 0:
        raise Halt('B5_manifest_check_failed')
    rc, _, _ = run(as_user(user, ['/usr/bin/sha256sum', '-c', '--quiet', 'MANIFEST.expected.sha256'], home),
                   300, cwd=fs(pkg))
    if rc != 0:
        raise Halt('B5_manifest_not_readable_by_service_user')
    steps.append({'id': 'B5', 'name': 'package promoted, manifest OK', 'result': 'PASS'})
    # B6a (r6.3): stop directory = dirname(projection_file). Owner v1 user, group projection_gid, mode 2710.
    stop_dir = stop_dir_of(p)
    os.mkdir(fs(stop_dir), 0o700)
    CTX['stop_dir_created'] = True
    os.chown(fs(stop_dir), uid, p['projection_gid'])
    os.chmod(fs(stop_dir), 0o2710)
    st = os.stat(fs(stop_dir))
    if st.st_uid != uid or st.st_gid != p['projection_gid'] or _stat.S_IMODE(st.st_mode) != 0o2710:
        raise Halt('B6_stop_dir_readback')
    steps.append({'id': 'B6a', 'name': 'stop directory created, readback', 'result': 'PASS'})
    # B6: state dir (0700) and lease file (0640, group = projection gid)
    os.mkdir(fs(p['state_dir']), 0o700)
    os.chown(fs(p['state_dir']), uid, gid)
    os.chmod(fs(p['state_dir']), 0o700)
    CTX['state_dir_created'] = True
    write_exclusive(p['lease_file'], b'', 0o640, uid, p['projection_gid'])
    CTX['lease_created'] = True
    steps.append({'id': 'B6', 'name': 'state dir and lease created', 'result': 'PASS'})
    # B7: unit from the template in the pinned daemon source. Credentials are referenced in place, not copied.
    # r6.3: the v1 values are written as explicit Environment= lines (no EnvironmentFile line at all).
    # r6.3.1 (N5): placeholders are substituted first, then the Environment= lines are inserted.
    with open(fs(src + '/' + TEMPLATE_REL), 'r', encoding='utf-8') as f:
        tpl = f.read()
    tpl = tpl.replace('<SERVICE_USER>', user).replace('<SERVICE_GROUP>', group)
    tpl = tpl.replace('<PACKAGE_DIR>', pkg).replace('<LEASE_FILE>', p['lease_file']).replace('<NODE_BIN>', CTX['node'])
    tpl = tpl.replace('<RELEASE_MANIFEST>', pkg + '/MANIFEST.expected.sha256')
    lines = tpl.split('\n')
    env_idx = [i for i, ln in enumerate(lines) if ln == 'EnvironmentFile=<ENV_FILE>']
    if len(env_idx) != 1:
        raise Halt('B7_template_env_line_count')
    env_lines = []
    for k in sorted(CTX.get('copy_env', {})):
        v = CTX['copy_env'][k]
        if unsafe_value(v) or unsafe_value(k):
            raise Halt('B7_env_value_unsafe')
        env_lines.append('Environment=%s=%s' % (k, v))
    extra = ('Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT=1\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_STATE_FILE=%s\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_WRITER_LEASE_FILE=%s\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION=%s\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_PROJECTION_GID=%d\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_STOP_CHALLENGE_SOCKET=%s\n'
             'Environment=CONET_VALIDATOR_DEPOSIT_REDEEM=%s\n'
             'Environment=CONET_VALIDATOR_CL_REWARD_PAYOUT_DEPLOY_BLOCK=%d') % (
        p['state_file'], p['lease_file'], p['projection_file'], p['projection_gid'], p['challenge_socket'],
        VDR, DEPLOY_BLOCK)
    for ln in ('\n'.join(env_lines) + '\n' + extra).split('\n'):
        if ln and unsafe_value(ln.split('=', 2)[-1]):
            raise Halt('B7_env_value_unsafe')
    lines[env_idx[0]:env_idx[0] + 1] = env_lines + extra.split('\n')
    unit = '\n'.join(lines)
    if re.search(r'<[A-Z_]+>', unit) or 'EnvironmentFile' in unit or extra.split('\n')[0] not in unit:
        raise Halt('B7_unit_render_incomplete')
    if unit.count('Environment=') != len(env_lines) + len(extra.split('\n')) + tpl.count('Environment='):
        raise Halt('B7_unit_render_incomplete')
    # r6.3.5: a unit with ProcSubset=pid needs CONET_CLAIM_BOOT_ID, which this tool does not pass; the daemon would
    # refuse to start (CLAIM_WRITER_BOOT_ID_UNAVAILABLE). Checked per line, ignoring case and surrounding spaces.
    if any(re.sub(r'\s*=\s*', '=', ln.strip()).lower() == 'procsubset=pid' for ln in unit.split('\n')):
        raise Halt('B7_template_procsubset_pid')
    write_exclusive(UNIT_PATH, unit.encode(), 0o644, ROOT_OWNER[0], ROOT_OWNER[1])
    CTX['unit_installed'] = True
    if not os.path.isdir(fs(DROPIN_DIR)):
        os.mkdir(fs(DROPIN_DIR), 0o755)
        CTX['dropin_dir_created'] = True
    drop = '[Service]\nEnvironment=CONET_VALIDATOR_CL_REWARD_PAYOUT_FRESH_START_B=%d\n' % FRESH_B
    CTX['dropin_sha'] = hashlib.sha256(drop.encode()).hexdigest()
    CTX['dropin_installed'] = True
    write_exclusive(DROPIN, drop.encode(), 0o644, ROOT_OWNER[0], ROOT_OWNER[1])
    steps.append({'id': 'B7', 'name': 'unit and one-shot drop-in written', 'result': 'PASS'})
    # B8: reload and read back (not enabled, Restart=no, SendSIGKILL=no)
    rc, _, _ = run(['/usr/bin/systemctl', 'daemon-reload'], 60)
    if rc != 0:
        raise Halt('B8_daemon_reload_failed')
    rb = sysctl_show(NEW_UNIT, ['UnitFileState', 'FragmentPath', 'User', 'Group', 'Restart', 'SendSIGKILL',
                                'TimeoutStopUSec', 'DropInPaths'])
    if rb.get('UnitFileState') not in ('static', 'disabled') or rb.get('Restart') != 'no' or rb.get('SendSIGKILL') != 'no':
        raise Halt('B8_readback_unit_fields')
    if rb.get('User') != user or rb.get('Group') != group or DROPIN not in rb.get('DropInPaths', ''):
        raise Halt('B8_readback_identity_or_dropin')
    with open(fs(DROPIN), 'rb') as f:
        if hashlib.sha256(f.read()).hexdigest() != CTX['dropin_sha']:
            raise Halt('B8_dropin_content_changed')
    steps.append({'id': 'B8', 'name': 'daemon-reload and readback', 'result': 'PASS'})
    # B9: pre-start check, fence and writer lock absent
    lock = p['state_dir'] + '/.' + os.path.basename(p['state_file']) + '.claim-writer-lock'
    if not absent(p['projection_file'] + '.fence') or not absent(lock):
        raise Halt('B9_fence_or_lock_present_before_start')
    steps.append({'id': 'B9', 'name': 'pre-start fence and lock absent', 'result': 'PASS'})
    return pkg


def start_and_readback(p, steps, facts):
    rc, _, _ = run(['/usr/bin/systemctl', 'start', NEW_UNIT], 120)
    facts['start_rc'] = rc
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        sleep(5)
        st = sysctl_show(NEW_UNIT, ['ActiveState'])
        if st.get('ActiveState') in ('failed', 'inactive') or os.path.exists(fs(p['state_file'])):
            break
    sleep(20)
    st = sysctl_show(NEW_UNIT, ['ActiveState', 'SubState', 'Result', 'ExecMainStatus'])
    facts['unit_state'] = {k: st.get(k) for k in ('ActiveState', 'SubState', 'Result', 'ExecMainStatus')}
    if st.get('ActiveState') != 'active':
        raise Halt('B10_unit_not_active_after_window')
    rc, jr, _ = run(['/usr/bin/journalctl', '-u', NEW_UNIT, '-n', '400', '--no-pager', '-o', 'cat'], 60)
    text = jr.decode('utf-8', 'replace') if rc == 0 else ''
    if rc != 0:
        raise Halt('B10_journal_unreadable')
    counts = {tok: text.count(tok) for tok in SIGNER_CALL_TOKENS}
    facts['journal_signer_counts'] = counts
    if any(counts.values()):
        raise Halt('B10_signer_call_in_journal')
    facts['journal'] = {'fresh_start_b_seen': 'fresh_start_b' in text,
                        'catchup_b_seen': 'catchupB=%d' % FRESH_B in text,
                        'refusal_marker_seen': 'refusing to start' in text or 'configuration refused' in text}
    facts['state_file_present'] = os.path.exists(fs(p['state_file']))
    if not facts['state_file_present']:
        raise Halt('B10_state_file_absent_after_start')
    with open(fs(p['state_file']), 'r', encoding='utf-8') as f:
        raw = f.read()
    doc = _json.loads(raw)
    facts['state'] = {'version': doc.get('version'), 'catchup_block': (doc.get('catchupPaidThrough') or {}).get('block')}
    if doc.get('version') != 3 or facts['state']['catchup_block'] != FRESH_B:
        raise Halt('B10_state_not_v3_at_fresh_b')
    if doc.get('settleIntents'):
        raise Halt('B10_settle_intents_not_empty')
    if re.search(r'"(txHash|transactionHash)"\s*:\s*"0x[0-9a-fA-F]{64}"', raw):
        raise Halt('B10_payment_tx_hash_present')
    steps.append({'id': 'B10', 'name': 'first start readback', 'result': 'PASS'})
    row = startup_audit(p)
    facts['startup_audit'] = None if row is None else {'stateSource': row.get('stateSource'),
                                                        'catchupB': row.get('catchupB'), 'stop': row.get('stop')}
    if row is None:
        raise Halt('B10_startup_audit_row_absent')
    if row.get('stateSource') != 'fresh_start_b' or row.get('catchupB') != FRESH_B or row.get('stop') is not True:
        raise Halt('B10_startup_receipt_mismatch')
    if row.get('intents') != {}:
        raise Halt('B10_intents_present_after_start')
    proj = fs(p['projection_file'])
    if not os.path.exists(proj):
        raise Halt('B10b_projection_absent')
    with open(proj, 'r', encoding='utf-8') as f:
        pdoc = _json.loads(f.read())
    if (pdoc.get('signerControl') or {}).get('stop') is not True:
        raise Halt('B10b_projection_not_stop')
    steps.append({'id': 'B10b', 'name': 'STOP projection reads stop=true', 'result': 'PASS'})
    steps.append({'id': 'B10a', 'name': 'startup receipt: fresh_start_b, catchupB, STOP, no intents', 'result': 'PASS'})


def startup_audit(p):
    """Last startup.stop row of the stop-audit file (the daemon's own startup receipt)."""
    path = fs(p['state_file'] + '.stop-audit.jsonl')
    if not os.path.exists(path):
        return None
    rows = []
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(_json.loads(line))
            except ValueError:
                continue
    starts = [x for x in rows if isinstance(x, dict) and x.get('event') == 'startup.stop']
    return starts[-1] if starts else None


def fence_present(p):
    return not absent(p['projection_file'] + '.fence')


def cleanup_dropin(steps, facts):
    """Removes only the drop-in this tool wrote (hash checked). Always attempted after a start or a halt."""
    try:
        if os.path.exists(fs(DROPIN)):
            with open(fs(DROPIN), 'rb') as f:
                if hashlib.sha256(f.read()).hexdigest() != CTX.get('dropin_sha'):
                    raise Halt('B11_dropin_changed_not_removed')
            os.remove(fs(DROPIN))
        rc, _, _ = run(['/usr/bin/systemctl', 'daemon-reload'], 60)
        if rc != 0:
            raise Halt('B11_daemon_reload_failed')
        rb = sysctl_show(NEW_UNIT, ['DropInPaths'])
        if DROPIN in rb.get('DropInPaths', '') or os.path.exists(fs(DROPIN)):
            raise Halt('B11_dropin_still_present')
        CTX['dropin_cleaned'] = True
        steps.append({'id': 'B11', 'name': 'one-shot drop-in removed and read back', 'result': 'PASS'})
    except Halt as h:
        steps.append({'id': 'B11', 'name': 'one-shot drop-in removal', 'result': 'FAIL', 'reason': h.code})
        facts['dropin_left_in_place'] = os.path.exists(fs(DROPIN))
    except Exception as exc:
        steps.append({'id': 'B11', 'name': 'one-shot drop-in removal', 'result': 'FAIL',
                      'reason': 'uncertain_%s' % type(exc).__name__})
        facts['dropin_left_in_place'] = True


def residue(p):
    """Paths that may remain after a halt. Reported in the receipt so that cleanup can be checked."""
    left = {'release_root': os.path.exists(fs(release_root(p))), 'stop_dir': os.path.exists(fs(stop_dir_of(p))),
            'state_dir': os.path.exists(fs(p['state_dir'])),
            'lease_file': os.path.exists(fs(p['lease_file'])), 'unit_file': os.path.exists(fs(UNIT_PATH)),
            'dropin_file': os.path.exists(fs(DROPIN))}
    return left


def run_stage(p, steps, facts):
    """Returns (verdict, exit code)."""
    facts_p, ok = stage_p(p, steps)
    facts.update(facts_p)
    if p['stage'] == 'P':
        return ('PASS', 0) if ok else ('FAIL', 1)
    if not ok:
        return 'FAIL', 1
    try:
        stage_b(p, steps, facts)
        start_and_readback(p, steps, facts)
        started_ok = True
    except Halt as h:
        started_ok = False
        steps.append({'id': 'B-HALT', 'result': 'FAIL', 'reason': h.code})
    except Exception as exc:
        started_ok = False
        steps.append({'id': 'B-HALT', 'result': 'FAIL', 'reason': 'uncertain_%s' % type(exc).__name__})
    if CTX.get('dropin_installed') or fence_present(p):
        try:
            if fence_present(p):
                steps.append({'id': 'B-FENCE', 'result': 'FAIL', 'reason': 'fence_residual_not_deleted'})
                facts['fence_residual'] = True
                run(['/usr/bin/systemctl', 'stop', NEW_UNIT], B_CAP['FENCE_STOP'])
        except Exception as exc:
            steps.append({'id': 'B-FENCE', 'result': 'FAIL', 'reason': 'uncertain_%s' % type(exc).__name__})
    cleanup_dropin(steps, facts)
    if started_ok and CTX.get('dropin_cleaned') and not facts.get('fence_residual'):
        return 'PASS', 0
    facts['residue'] = residue(p)
    return 'HALTED_IN_PLACE', 3


def _summary(facts):
    keep = {}
    for k, v in facts.items():
        if isinstance(v, (str, int, bool)) or v is None:
            keep[k] = v
        elif isinstance(v, dict):
            keep[k] = {kk: vv for kk, vv in v.items() if isinstance(vv, (str, int, bool, type(None), dict))}
    return keep


def _on_term(signum, frame):
    raise Halt('terminated')


# S3 switches two already staged, release-gated installations. It never runs P/B
# or their cleanup. Source provenance, operator exclusion and approval are
# external preconditions; an approval reference is a receipt, not authority.
S3_OLD = '52b537d2078e5c13a8b79e96e5d4c100fe352ac0'
S3_NEW = '748194ab1ad2be3dc6b9859f7b85ce3c948f2f18'
S3_NINTH = '1cf113daac6bf894a3eb293f7f1fa8dadbf533ac'
S3_EARLIER = '4b5de583d3596a2f5b0023b3a3306aafc151fb0f'
S3_SECOND = 'e031ee36a5a00dc1656802c23a4cf2e8126da4a2'
S3_THIRD = '81229584f0c247ccd72727cbf4a5c046ea22820f'
S3_FOURTH = '55685b96604868ee288a891f4117e236858e6f84'
S3_FIFTH = 'ebe5ea4a1183159c90ff217b8c69e34bd9c78ee1'
S3_SIXTH = '169c48abe6d1739f9dca392cd268e0e71f7903f7'
S3_SEVENTH = 'da890a48875501895b2b1027e96ba0eabe70924c'
S3_EIGHTH = '187d2625f4c8f6dc2eb6c09ff12cc7271d0762f6'
S3_PINS = {
    S3_OLD: ('56bc078ef8548368fc99d046d4d2840f66c36a12df9993cac119fad78a02b741',
             'cdb5a30eeeb63b92e4dae66863b85b397cf2e651aaefa70352b9700f1bf40a8a'),
    S3_NEW: ('1c6d5aec2c436b4138f8e4481319135bfe6c3d116be326e7f453719abb114ea7',
             '668df2e8b1b6a726afd1ad8b77a39d55a82d0678376eda716dfa568db30c76d2')}
S3_LOCK = 'fe9bbee8e579b82b5a16c51e1f23fa98793de394728e076705e50cb16418e627'
S3_EARLIER_OVERRIDE = DROPIN_DIR + '/11-release-' + S3_EARLIER[:8] + '.conf'
S3_SECOND_OVERRIDE = DROPIN_DIR + '/12-release-' + S3_SECOND[:8] + '.conf'
S3_THIRD_OVERRIDE = DROPIN_DIR + '/13-release-' + S3_THIRD[:8] + '.conf'
S3_FOURTH_OVERRIDE = DROPIN_DIR + '/14-release-' + S3_FOURTH[:8] + '.conf'
S3_FIFTH_OVERRIDE = DROPIN_DIR + '/15-release-' + S3_FIFTH[:8] + '.conf'
S3_SIXTH_OVERRIDE = DROPIN_DIR + '/16-release-' + S3_SIXTH[:8] + '.conf'
S3_SEVENTH_OVERRIDE = DROPIN_DIR + '/17-release-' + S3_SEVENTH[:8] + '.conf'
S3_EIGHTH_OVERRIDE = DROPIN_DIR + '/18-release-' + S3_EIGHTH[:8] + '.conf'
S3_NINTH_OVERRIDE = DROPIN_DIR + '/19-release-' + S3_NINTH[:8] + '.conf'
S3_PRIOR_OVERRIDE = DROPIN_DIR + '/20-release-' + S3_OLD[:8] + '.conf'
S3_OVERRIDE = DROPIN_DIR + '/21-release-' + S3_NEW[:8] + '.conf'


def _require(condition, reason):
    if not condition:
        raise Halt('S3_' + reason)


def _trusted(path):
    st = os.lstat(path)
    _require(os.path.realpath(path) == path and st.st_uid == 0 and not st.st_mode & 0o022
             and (_stat.S_ISREG(st.st_mode) or _stat.S_ISDIR(st.st_mode)), 'untrusted_path')
    return path


def _override(pkg):
    return ('[Service]\nWorkingDirectory=' + pkg + '\nExecStartPre=\n'
            'ExecStartPre=/usr/bin/sha256sum -c ' + pkg + '/MANIFEST.expected.sha256\n').encode()


def _release_set(configs, dropins):
    # Pure: the live drop-ins are exactly the two site-pinned release files plus the 11 through 20 overrides, each once, with no 21 release override.
    _require(len(dropins) == 2 and len(set(dropins)) == 2
             and not {S3_EARLIER_OVERRIDE, S3_SECOND_OVERRIDE, S3_THIRD_OVERRIDE, S3_FOURTH_OVERRIDE,
                      S3_FIFTH_OVERRIDE, S3_SIXTH_OVERRIDE, S3_SEVENTH_OVERRIDE, S3_EIGHTH_OVERRIDE,
                      S3_NINTH_OVERRIDE, S3_PRIOR_OVERRIDE, S3_OVERRIDE} & set(dropins)
             and sorted(configs[1:]) == sorted(dropins + [S3_EARLIER_OVERRIDE, S3_SECOND_OVERRIDE,
                                                          S3_THIRD_OVERRIDE, S3_FOURTH_OVERRIDE,
                                                          S3_FIFTH_OVERRIDE, S3_SIXTH_OVERRIDE,
                                                          S3_SEVENTH_OVERRIDE, S3_EIGHTH_OVERRIDE,
                                                          S3_NINTH_OVERRIDE, S3_PRIOR_OVERRIDE]),
             'release_config')


def _prior_ok(original, old, earlier, second, third, fourth, fifth, sixth, seventh, eighth, ninth):
    # Pure: the 20, 11, 12, 13, 14, 15, 16, 17, 18 and 19 overrides must be byte-identical to the templates rendered for the old, earlier, second, third, fourth, fifth, sixth, seventh, eighth and ninth packages.
    _require(original.get(S3_PRIOR_OVERRIDE) == _override(old), 'prior_override')
    _require(original.get(S3_EARLIER_OVERRIDE) == _override(earlier), 'prior_override')
    _require(original.get(S3_SECOND_OVERRIDE) == _override(second), 'prior_override')
    _require(original.get(S3_THIRD_OVERRIDE) == _override(third), 'prior_override')
    _require(original.get(S3_FOURTH_OVERRIDE) == _override(fourth), 'prior_override')
    _require(original.get(S3_FIFTH_OVERRIDE) == _override(fifth), 'prior_override')
    _require(original.get(S3_SIXTH_OVERRIDE) == _override(sixth), 'prior_override')
    _require(original.get(S3_SEVENTH_OVERRIDE) == _override(seventh), 'prior_override')
    _require(original.get(S3_EIGHTH_OVERRIDE) == _override(eighth), 'prior_override')
    _require(original.get(S3_NINTH_OVERRIDE) == _override(ninth), 'prior_override')


def _package(root, rev):
    return root + '/cl-main-' + rev[:8] + '/cl-payout-v2'


def _verify_release(root, rev):
    pkg = _trusted(_package(root, rev))
    base = _trusted(os.path.dirname(pkg))
    manifest, expected = S3_PINS[rev]
    with open(_trusted(base + '/BUILD-INFO'), encoding='ascii') as f:
        info = f.read().splitlines()
    _require(info[1:] == ['source-commit ' + rev, 'node v22.22.1', 'npm 9.2.0', 'tsc 5.8.3',
                          'deps=npm-ci', 'lockfile-sha256 ' + S3_LOCK, 'manifest-sha256 ' + manifest,
                          'releasable: yes (dependencies installed by npm ci from package-lock.json)'], 'build')
    _trusted(pkg + '/node_modules')
    for path, pin in ((base + '/MANIFEST.sha256', manifest), (pkg + '/MANIFEST.expected.sha256', expected)):
        with open(_trusted(path), 'rb') as f:
            data = f.read()
        _require(hashlib.sha256(data).hexdigest() == pin, 'manifest')
        for line in data.decode('ascii').splitlines():
            digest, name = line.split('  ')
            _require(sha256_file(_trusted(os.path.normpath(pkg + '/' + name))) == digest, 'artifact')


def _unit():
    keys = ('UnitFileState ActiveState SubState Result MainPID ControlPID ExecMainPID ExecMainCode ExecMainStatus '
            'ExecMainStartTimestampMonotonic ExecMainExitTimestampMonotonic NRestarts Restart SendSIGKILL '
            'Job NeedDaemonReload FragmentPath DropInPaths WorkingDirectory Environment User ExecStart '
            'ExecStartPre ExecStop ExecStopPost TimeoutStopUSec').split()
    rc, out, _ = run(['/usr/bin/systemctl', 'show', '--all', '--no-pager', '-p', ','.join(keys), NEW_UNIT], 15)
    unit = parse_kv(out.decode())
    hooks = ('ExecStop', 'ExecStopPost')
    missing = set(keys) - set(unit)
    if missing and missing.issubset(hooks):
        _require(rc == 0 and not (set(unit) - set(keys)), 'hook_show')
        for k in hooks:
            lines = [line for line in out.decode().splitlines() if line.partition('=')[0].strip() == k]
            _require(lines == ([k + '='] if k in unit else []), 'hook_show')
        # A missing line alone never proves that a stop hook is empty.
        obj = '/org/freedesktop/systemd1/unit/' + NEW_UNIT.replace('-', '_2d').replace('.', '_2e')
        bus = ['/usr/bin/busctl', '--system', '--no-pager', '--auto-start=no', 'get-property',
               'org.freedesktop.systemd1', obj]
        rc_id, identity, err = run(bus + ['org.freedesktop.systemd1.Unit', 'Id'], 5)
        _require(rc_id == 0 and not err and identity == ('s "' + NEW_UNIT + '"\n').encode(), 'hook_unit')
        for hook in hooks:
            code, value, error = run(bus + ['org.freedesktop.systemd1.Service', hook], 5)
            _require(code == 0 and not error and value == b'a(sasbttttuii) 0\n', 'hook_' + hook)
        unit.update({k: '' for k in missing})
    _require(rc == 0 and set(keys) == set(unit) and unit['Job'] in ('', '0')
             and unit['UnitFileState'] in ('static', 'disabled')
             and unit['NeedDaemonReload'] == 'no' and unit['FragmentPath'] == UNIT_PATH
             and unit['Restart'] == 'no' and unit['SendSIGKILL'] == 'no' and unit['NRestarts'] == '0'
             and not unit['ExecStop'] and not unit['ExecStopPost']
             and unit['TimeoutStopUSec'] in ('5min', '300s') and unit['ControlPID'] == '0'
             and unit['Result'] == 'success', 'unit')
    return unit


def _site(p):
    # The operator independently pins the canonical digest before any live reads.
    # Never derive expected values from a mount, the unit or active drop-ins.
    path = p['site_file']
    _require(os.path.isabs(path) and os.path.realpath(path) == path, 'site_path')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        _require(_stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                 and _stat.S_IMODE(st.st_mode) in (0o400, 0o600) and 0 < st.st_size <= 4096, 'site_file')
        raw = f.read(4097)
        _require(len(raw) == st.st_size and os.path.samestat(st, os.lstat(path)), 'site_changed')
    pairs = _json.loads(raw.decode('ascii'), object_pairs_hook=list)
    _require(isinstance(pairs, list) and len(pairs) == 3 and all(type(x) is tuple for x in pairs), 'site_keys')
    config = dict(pairs)
    _require(set(config) == {'device', 'release', 'guardian'}, 'site_keys')
    device, release, guardian = (config[k] for k in ('device', 'release', 'guardian'))
    _require(re.fullmatch(r'/dev/[a-zA-Z0-9_-]+', device) and release != guardian
             and all(re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.conf', name)
                     for name in (release, guardian)), 'site_values')
    _require(params_binding(config) == p['site_sha256'], 'site_digest')
    return device.encode('ascii'), sorted([DROPIN_DIR + '/' + name for name in (release, guardian)])


def _paths(unit, device):
    root = _trusted(os.path.dirname(os.path.dirname(unit['WorkingDirectory'])))
    env = parse_environment_show(unit['Environment'])
    paths = []
    for suffix in ('STATE_FILE', 'STOP_PROJECTION', 'WRITER_LEASE_FILE', 'STOP_CHALLENGE_SOCKET', 'OPS_SOCKET'):
        path, = [v for k, v in env if k == 'CONET_VALIDATOR_CL_REWARD_PAYOUT_' + suffix]
        _require(os.path.isabs(path) and os.path.realpath(path) == path, 'binding')
        paths.append(path)
    _require(len(set(paths)) == 5 and re.fullmatch(r'/[a-zA-Z0-9_./-]+', root), 'paths')
    for directory in {root, os.path.dirname(paths[0]), os.path.dirname(paths[1])}:
        rc, out, _ = run(['/usr/bin/findmnt', '-T', directory, '-n', '-o', 'SOURCE'], 10)
        _require(rc == 0 and out == device + b'\n' and shutil.disk_usage(directory).free >= 2**30, 'volume')
    return root, paths


def _status(path, pid, uid, warm=False):
    import math
    import socket
    import struct
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(path)
        peer = struct.unpack('3i', s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        _require(peer[:2] == (pid, uid), 'ops_peer')
        s.sendall(b'{"v":1,"cmd":"status"}\n')
        with s.makefile('rb') as reader:
            line = reader.readline(65536)
        _require(line.endswith(b'\n'), 'status_short')
        reply = _json.loads(line)
        _require(reply['ok'] is True and reply['stop'] is True and reply['lane'] == 'stopped'
                 and reply['availablePermit'] is False and reply['writeUncertain'] is False
                 and reply['signer']['ready'] is True, 'status')
        if not warm:
            return None
        ms = reply.get('sidecarWarmMs')
        _require(reply.get('sidecarWarm') is True and type(ms) in (int, float)
                 and math.isfinite(ms) and ms >= 0, 'sidecar_cold')
        return ms


def _read(path):
    _require(_stat.S_ISREG(os.lstat(path).st_mode) and os.path.realpath(path) == path, 'file')
    with open(path, 'rb') as f:
        return f.read()


def _snapshot(paths):
    state, projection = paths[:2]
    raw = _read(state)
    ledger, stop = _json.loads(raw), _json.loads(_read(projection))
    _require(ledger['version'] == 3 and isinstance(ledger['settleIntents'], list)
             and stop['version'] == 2 and stop['signerControl']['stop'] is True
             and ledger['signerControl']['stop'] is True and absent(projection + '.fence'), 'stop')
    side = state + '.withdraw-intents.jsonl'
    _require(_stat.S_ISREG(os.lstat(side).st_mode), 'sidecar')
    digest = hashlib.sha256()
    with open(side, 'rb') as f:
        first = f.readline(4096)
        checksum, body = first[:-1].split(b'\t')
        header = _json.loads(body)
        _require(first.endswith(b'\n') and hashlib.sha256(body).hexdigest().encode() == checksum
                 and header['kind'] == 'header' and re.fullmatch('[a-f0-9]{32,128}', header['id'])
                 and header['id'] == ledger['metrics']['laneIntentSidecarId'], 'side_binding')
        digest.update(first)
        for chunk in iter(lambda: f.read(1048576), b''):
            digest.update(chunk)
    return hashlib.sha256(raw).digest(), digest.digest()


def _audit(state, pid, legacy=False):
    raw = _read(state + '.stop-audit.jsonl')
    _require(raw.endswith(b'\n'), 'audit_tail')
    rows = [_json.loads(line) for line in raw.splitlines()]
    first = max(i for i, r in enumerate(rows) if r['event'] == 'startup.stop')
    generation = rows[first]['writerGeneration']
    _require(re.fullmatch('[0-9a-f]{32}', generation), 'generation')
    pending = False
    prev = None
    for row in rows[first:]:
        event = row['event']
        _require(row['pid'] == pid and generation and row['writerGeneration'] == generation
                 and row['stop'] is (event != 'release.applied'), 'audit_identity')
        if legacy and event == 'stop.engaged' and pending and prev == 'release.requested':
            pending = False
        elif event == 'release.requested':
            _require(not pending, 'multiple_requests')
            pending = True
        elif event == 'release.applied':
            _require(pending, 'unpaired_apply')
            pending = False
        else:
            _require(event in ('startup.stop', 'stop.engaged'), 'audit_event')
        prev = event
    _require(not pending and rows[-1]['stop'] is True, 'request_pending')
    return raw


def _writers(uid, lease):
    processes = set()
    for name in os.listdir('/proc'):
        if not name.isdecimal():
            continue
        path = '/proc/' + name
        try:
            if os.stat(path).st_uid == uid:
                with open(path + '/cmdline', 'rb') as f:
                    if any(os.path.basename(arg) == b'resident-entry.mjs' for arg in f.read().split(b'\0')):
                        processes.add(int(name))
        except FileNotFoundError:
            _require(absent(path), 'proc_race')
    st = os.lstat(lease)
    _require(_stat.S_ISREG(st.st_mode), 'lease_file')
    holders = []
    with open('/proc/locks', encoding='ascii') as f:
        for line in f:
            fields = line.replace('-> ', '').split()
            major, minor, inode = fields[5].split(':')
            if (int(major, 16), int(minor, 16), int(inode)) == (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino):
                _require(fields[1:4] == ['FLOCK', 'ADVISORY', 'WRITE'] and '->' not in line, 'lease_unknown')
                holders.append(int(fields[4]))
    return processes, holders


S3_BUS = '/run/dbus/system_bus_socket'


def _unit_obj():
    return '/org/freedesktop/systemd1/unit/' + NEW_UNIT.replace('-', '_2d').replace('.', '_2e')


def _bus_call(serial, dest, path, iface, member):
    # D-Bus METHOD_CALL without body, little endian, protocol version 1.
    import struct

    def pad(data, boundary):
        return data + b'\0' * (-len(data) % boundary)

    items = []
    for code, sig, text in ((1, 'o', path), (2, 's', iface), (3, 's', member), (6, 's', dest)):
        head = bytes([code, 1]) + sig.encode('ascii') + b'\0'
        items.append(pad(head, 4) + struct.pack('<I', len(text)) + text.encode('ascii') + b'\0')
    fields = b''.join(pad(item, 8) if i < len(items) - 1 else item for i, item in enumerate(items))
    return pad(b'l\x01\x00\x01' + struct.pack('<III', 0, serial, len(fields)) + fields, 8)


def _bus_read(sock, serial):
    # Reads up to 32 messages until a METHOD_RETURN or ERROR with REPLY_SERIAL == serial; returns its body.
    import struct

    def take(size):
        data = b''
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            _require(chunk != b'', 'unit_ref')
            data += chunk
        return data

    def fields(data):
        out, pos = {}, 0
        while pos < len(data):
            pos += -pos % 8
            code, slen = data[pos], data[pos + 1]
            sig = data[pos + 2:pos + 2 + slen]
            _require(data[pos + 2 + slen:pos + 3 + slen] == b'\0', 'unit_ref')
            pos += 3 + slen
            pos += -pos % 4
            if sig in (b's', b'o'):
                n = struct.unpack('<I', data[pos:pos + 4])[0]
                value = data[pos + 4:pos + 4 + n]
                _require(len(value) == n and data[pos + 4 + n:pos + 5 + n] == b'\0', 'unit_ref')
                pos += 5 + n
            elif sig == b'g':
                n = data[pos]
                value = data[pos + 1:pos + 1 + n]
                _require(len(value) == n and data[pos + 1 + n:pos + 2 + n] == b'\0', 'unit_ref')
                pos += 2 + n
            elif sig == b'u':
                value = struct.unpack('<I', data[pos:pos + 4])[0]
                pos += 4
            else:
                _require(False, 'unit_ref')
            out[code] = value
        return out

    for _ in range(32):
        head = take(16)
        _require(head[:1] == b'l' and head[3] == 1, 'unit_ref')
        body_len, _serial, arr_len = struct.unpack('<III', head[4:16])
        _require(arr_len <= 1024 and body_len <= 1024, 'unit_ref')
        pad = (-(16 + arr_len)) % 8
        rest = take(arr_len + pad + body_len)
        if head[1] in (2, 3) and fields(rest[:arr_len]).get(5) == serial:
            _require(head[1] == 2, 'unit_ref')
            return rest[arr_len + pad:]
    _require(False, 'unit_ref')


def _hold():
    # Keeps one system-bus connection holding a reference on the old unit until the new process is checked.
    import socket
    import struct
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(5)
        sock.connect(S3_BUS)
        sock.sendall(b'\0')
        sock.sendall(b'AUTH EXTERNAL ' + str(os.geteuid()).encode().hex().encode() + b'\r\n')
        line = b''
        while not line.endswith(b'\r\n'):
            _require(len(line) < 256, 'unit_ref')
            chunk = sock.recv(1)
            _require(chunk != b'', 'unit_ref')
            line += chunk
        _require(line.startswith(b'OK '), 'unit_ref')
        sock.sendall(b'BEGIN\r\n')
        sock.sendall(_bus_call(1, 'org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello'))
        body = _bus_read(sock, 1)
        _require(len(body) >= 5 and struct.unpack('<I', body[:4])[0] + 5 == len(body) and body[-1:] == b'\0',
                 'unit_ref')
        peer = body[4:-1].decode('ascii')
        _require(re.fullmatch(r':[0-9]+\.[0-9]+', peer) is not None, 'unit_ref')
        sock.sendall(_bus_call(2, 'org.freedesktop.systemd1', _unit_obj(), 'org.freedesktop.systemd1.Unit', 'Ref'))
        _require(_bus_read(sock, 2) == b'', 'unit_ref')
    except Halt:
        sock.close()
        raise
    except Exception:
        sock.close()
        _require(False, 'unit_ref')
    return sock, peer


def _held(name):
    rc, out, err = run(['/usr/bin/busctl', '--system', '--no-pager', '--auto-start=no', 'get-property',
                        'org.freedesktop.systemd1', _unit_obj(), 'org.freedesktop.systemd1.Unit', 'Refs'], 5)
    _require(rc == 0 and err == b'' and out.startswith(b'as ') and ('"' + name + '"').encode() in out.split(),
             'unit_ref')


S3_STARTUP_WAIT = 1500


def _await_ops(ops, pid, stopped):
    # Bounded wait for the control socket of the same new process. Readiness is judged by the caller.
    deadline = time.monotonic() + S3_STARTUP_WAIT
    probe = 0.0
    while absent(ops):
        now = time.monotonic()
        _require(now < deadline and int(_unit()['MainPID']) == pid, 'startup')
        if now >= probe:
            _require(stopped(), 'startup_state')
            probe = now + 10
        time.sleep(0.2)


def _control(*args):
    rc, _, _ = run(['/usr/bin/systemctl', *args], 310 if args[0] == 'stop' else 90)
    _require(rc == 0, args[0])


def _switch(p, steps):
    ref = p['approval_ref']
    _require(set(p) == {'stage', 'approval_ref', 'from', 'to', 'script_sha256', 'site_file', 'site_sha256'}
             and p['from'] == S3_OLD and p['to'] == S3_NEW and p['script_sha256'] == sha256_file(__file__)
             and re.fullmatch(r'CL-R6-S3-[0-9]{8}T[0-9]{4}Z', ref), 'approval')
    time.strptime(ref[9:], '%Y%m%dT%H%MZ')
    device, dropins = _site(p)
    unit = _unit()
    root, paths = _paths(unit, device)
    state, projection, lease, challenge, ops = paths
    uid = pwd.getpwnam(unit['User']).pw_uid
    old_pid = int(unit['MainPID'])
    started = int(unit['ExecMainStartTimestampMonotonic'])
    _require(uid > 0 and old_pid > 1 and started > 0 and absent(S3_OVERRIDE), 'initial')
    lock = os.path.join(os.path.dirname(state), '.' + os.path.basename(state) + '.claim-writer-lock')
    old, new = (_package(root, rev) for rev in (S3_OLD, S3_NEW))
    earlier = _package(root, S3_EARLIER)
    second = _package(root, S3_SECOND)
    third = _package(root, S3_THIRD)
    fourth = _package(root, S3_FOURTH)
    fifth = _package(root, S3_FIFTH)
    sixth = _package(root, S3_SIXTH)
    seventh = _package(root, S3_SEVENTH)
    eighth = _package(root, S3_EIGHTH)
    ninth = _package(root, S3_NINTH)
    configs = [UNIT_PATH] + unit['DropInPaths'].split()
    _require(len(set(configs)) == len(configs) and all(k.startswith(DROPIN_DIR + '/') for k in configs[1:]),
             'dropins')
    _require(_stat.S_ISREG(os.lstat(lease).st_mode), 'lease_type')
    lease_id = os.lstat(lease)
    _require(lease_id.st_nlink == 1 and lease_id.st_uid == uid and _stat.S_IMODE(lease_id.st_mode) == 0o640,
             'lease_owner')
    _release_set(configs, dropins)
    original = {path: _read(_trusted(path)) for path in configs}
    _prior_ok(original, old, earlier, second, third, fourth, fifth, sixth, seventh, eighth, ninth)
    override = _override(new)
    warm = {}

    def check(pkg, pid):
        u = _unit()
        files = dict(original)
        if pkg == new:
            files[S3_OVERRIDE] = override
        _require(sorted([UNIT_PATH] + u['DropInPaths'].split()) == sorted(files)
                 and all(_read(_trusted(k)) == v for k, v in files.items())
                 and u['WorkingDirectory'] == pkg and u['User'] == unit['User']
                 and u['Environment'] == unit['Environment'] and os.path.samestat(lease_id, os.lstat(lease))
                 and old not in u['Environment'] and u['ExecStart'].count('argv[]=') == 1
                 and re.search(r'argv\[\]=/usr/bin/flock --no-fork -n ' + re.escape(lease) +
                               r' /[\w./-]+/node -r \./signer/dist/src/noWebSocket\.js \./resident-entry\.mjs ;',
                               u['ExecStart'])
                 and u['ExecStartPre'].count('argv[]=') == 1
                 and 'argv[]=/usr/bin/sha256sum -c ' + pkg + '/MANIFEST.expected.sha256 ;' in u['ExecStartPre'],
                 'effective_config')
        _require(int(u['MainPID']) == pid and _writers(uid, lease) == (({pid}, [pid]) if pid else (set(), [])),
                 'writer')
        if not pid:
            _require(u['ActiveState'] == 'inactive' and u['SubState'] == 'dead' and u['ExecMainCode'] == '1'
                     and u['ExecMainStatus'] == '0' and int(u['ExecMainPID']) == old_pid
                     and int(u['ExecMainStartTimestampMonotonic']) == started
                     and int(u['ExecMainExitTimestampMonotonic']) > started, 'exit_not_proven')
            _require(all(absent(k) for k in ('/proc/%d' % old_pid, lock, challenge, ops)), 'residue')
            return
        _require(u['ActiveState'] == 'active' and u['SubState'] == 'running' and int(u['ExecMainPID']) == pid
                 and (int(u['ExecMainStartTimestampMonotonic']) == started if pid == old_pid
                      else int(u['ExecMainStartTimestampMonotonic']) > started)
                 and os.readlink('/proc/%d/cwd' % pid) == pkg and _stat.S_ISDIR(os.lstat(lock).st_mode)
                 and all(_stat.S_ISSOCK(os.lstat(k).st_mode) for k in (challenge, ops)), 'live')
        owner = _json.loads(_read(lock + '/owner.json'))
        _require(owner['pid'] == pid and owner['ledger'] == state, 'owner')
        warm['ms'] = _status(ops, pid, uid, warm=(pkg == new))
        return _audit(state, pid)

    _verify_release(root, S3_OLD)
    _verify_release(root, S3_NEW)
    audit = check(old, old_pid)
    snapshot = _snapshot(paths)
    hold, peer = _hold()
    _held(peer)
    steps.append('unit_ref_held')
    _require(check(old, old_pid) == audit and absent(projection + '.fence'), 'preflight_changed')
    steps.append('preflight_stopped')
    steps.append('stop_attempt')
    _control('stop', NEW_UNIT)

    def quiescent(pkg):
        check(pkg, 0)
        _require(_snapshot(paths) == snapshot and _audit(state, old_pid) == audit, 'old_changed')
        check(pkg, 0)
        _require(absent(projection + '.fence'), 'stop')

    quiescent(old)
    steps.append('exited_zero_no_writer')
    with open(S3_OVERRIDE, 'xb') as f:
        f.write(override)
        f.flush()
        os.fsync(f.fileno())
    _control('daemon-reload')
    _verify_release(root, S3_NEW)
    quiescent(new)
    steps.append('start_attempt')
    _control('start', NEW_UNIT)
    new_pid = int(_unit()['MainPID'])
    _require(new_pid > 1 and new_pid != old_pid, 'new_pid')
    _await_ops(ops, new_pid, lambda: _snapshot(paths) == snapshot and absent(projection + '.fence'))
    current = check(new, new_pid)
    extra = current[len(audit):]
    _require(current.startswith(audit) and extra.count(b'\n') == 1, 'audit_delta')
    startup = _json.loads(extra)
    _require(startup['event'] == 'startup.stop' and startup['previousStop'] is True
             and startup['stateSource'] == 'file' and startup['retiredPermit'] is None
             and startup['writerGeneration'] != _json.loads(audit.splitlines()[-1])['writerGeneration'], 'startup_stop')
    steps.append('new_stopped')
    hold.close()
    steps.append('sidecar_warm_ms=' + _json.dumps(warm['ms']))
    until = time.monotonic() + 120
    files = (state, state + '.withdraw-intents.jsonl', projection)
    baseline = tuple(os.lstat(k) for k in files)
    _require(_snapshot(paths) == snapshot, 'startup_ledger')
    while True:
        _require(all((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
                     (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns)
                     for st, now in zip(baseline, map(os.lstat, files))) and absent(projection + '.fence')
                 and check(new, new_pid) == current, 'continuity')
        if time.monotonic() >= until:
            break
        time.sleep(min(10, max(0, until - time.monotonic())))
    _verify_release(root, S3_NEW)
    _require(_snapshot(paths) == snapshot and check(new, new_pid) == current, 'final')
    steps.append('observed_120s')


def _stage_s3(raw):
    import fcntl
    steps, rc, reason = [], 3, 'unknown'
    try:
        fd = os.open(_trusted(DROPIN_DIR), os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _switch(raw, steps)
            rc, reason = 0, 'stopped'
        finally:
            os.close(fd)
    except Halt as h:
        reason = h.code
    except Exception as exc:
        reason = 'uncertain_' + type(exc).__name__
    print(_json.dumps({'stage': 'S3', 'steps': steps, 'reason': reason,
                       'verdict': 'STOP_VERIFIED' if rc == 0 else 'HALTED_IN_PLACE'}))
    return rc


# ---------- Split restart stages: S3S stops the old unit, S3A archives its residue, S3T starts the new unit ----------
# Each stage prints one JSON line {stage, verdict, steps, reason, record}. The record holds digests, integers,
# booleans and fixed words only; paths are never printed. The stages reuse the release, writer and status helpers.

S3X_OK = {'S3S': 'OLD_STOPPED', 'S3A': 'ARCHIVED', 'S3T': 'STOP_VERIFIED'}
S3X_FENCE_MARK = b'CONET_CLAIM_STOP_FENCE_V1\n'
# Ledger paths the start may change. The two cursors must also equal the ledger's paid-through block (ledger_cursor).
S3X_LEDGER_FIELDS = frozenset(['signerControl.stop', 'updatedAt', 'metrics.lastHistoryCursor',
                               'metrics.lastRealtimeCursor'])
# Projection paths the start may change. After the start the projection must equal the stop-only document.
S3X_PROJECTION_FIELDS = frozenset(['version', 'writer', 'signerControl.stop'])
# Metrics keys the current ledger writer emits. Any other key is refused before the old unit is stopped.
S3X_KNOWN_METRICS = frozenset(['historicalBlocksScannedTotal', 'realtimeBlocksScannedTotal',
                               'historicalPendingFlushed', 'realtimePendingFlushed', 'lastHistoryCursor',
                               'lastRealtimeCursor', 'updatedAt', 'explicitHolds', 'unusableIndexRows',
                               'laneIntentSidecarId'])
S3X_DIGESTS = ('state', 'sidecar', 'projection', 'audit')
S3X_EXIT_STATES = (('inactive', 'dead', 'success', '1', '0'), ('failed', 'failed', 'exit-code', '1', '2'))
S3X_SHOW_KEYS = ('ActiveState SubState Result MainPID ExecMainPID ExecMainCode ExecMainStatus '
                 'ExecMainStartTimestampMonotonic ExecMainExitTimestampMonotonic Job ControlPID NeedDaemonReload '
                 'FragmentPath DropInPaths WorkingDirectory Environment User ExecStart ExecStartPre '
                 'NRestarts Restart').split()


def _s3x_params(p, stage):
    base = {'stage', 'approval_ref', 'from', 'to', 'script_sha256', 'site_file', 'site_sha256'}
    keys = base if stage == 'S3S' else base | {'old_pid', 'state_sha256', 'sidecar_sha256',
                                              'projection_sha256', 'audit_sha256'}
    ref = p.get('approval_ref')
    _require(set(p) == keys and p['stage'] == stage and p['from'] == S3_OLD and p['to'] == S3_NEW
             and p['script_sha256'] == sha256_file(__file__)
             and isinstance(ref, str) and re.fullmatch('CL-R6-%s-[0-9]{8}T[0-9]{4}Z' % stage, ref) is not None,
             'approval')
    time.strptime(ref.split('-', 3)[3], '%Y%m%dT%H%MZ')
    if stage != 'S3S':
        _require(type(p['old_pid']) is int and p['old_pid'] > 1, 'params_pid')
        for name in S3X_DIGESTS:
            value = p[name + '_sha256']
            _require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None, 'params_digest')


def _s3x_flag(doc):
    control = doc.get('signerControl') if isinstance(doc, dict) else None
    if not isinstance(control, dict) or 'stop' not in control:
        return 'absent'
    if control['stop'] is True:
        return 'true'
    if control['stop'] is False:
        return 'false'
    return 'other'


def _s3x_sidecar_bound(raw, ledger):
    # Same binding as _snapshot: the header line carries a checksum of its body and the ledger's sidecar id.
    _require(b'\n' in raw[:4097], 'sidecar_header')
    first = raw[:raw.index(b'\n') + 1]
    parts = first[:-1].split(b'\t')
    _require(len(parts) == 2, 'sidecar_header')
    checksum, body = parts
    header = _json.loads(body)
    _require(hashlib.sha256(body).hexdigest().encode() == checksum and header['kind'] == 'header'
             and re.fullmatch('[a-f0-9]{32,128}', header['id']) is not None
             and header['id'] == ledger['metrics']['laneIntentSidecarId'], 'sidecar_binding')


def _s3x_snapshot(paths):
    # Digests, sizes and line counts of the four state files, the stop flags, and the fence. No semantic gate.
    state, projection = paths[0], paths[1]
    side = state + '.withdraw-intents.jsonl'
    audit = state + '.stop-audit.jsonl'
    data = {'state': _read(state), 'sidecar': _read(side), 'projection': _read(projection), 'audit': _read(audit)}
    rec = {}
    for name in S3X_DIGESTS:
        rec[name + '_sha256'] = hashlib.sha256(data[name]).hexdigest()
        rec[name + '_bytes'] = len(data[name])
        rec[name + '_lines'] = data[name].count(b'\n')
    ledger = _json.loads(data['state'])
    rec['ledger_stop'] = _s3x_flag(ledger)
    rec['projection_stop'] = _s3x_flag(_json.loads(data['projection']))
    _s3x_sidecar_bound(data['sidecar'], ledger)
    fence = projection + '.fence'
    rec['fence_present'] = not absent(fence)
    rec['fence_sha256'] = hashlib.sha256(_read(fence)).hexdigest() if rec['fence_present'] else 'none'
    return rec, data


def _s3x_strip(rec):
    return {k: v for k, v in rec.items() if not k.startswith('fence')}


def _s3x_match_params(rec, p):
    for name in S3X_DIGESTS:
        _require(rec[name + '_sha256'] == p[name + '_sha256'], 'digest_params')


def _s3x_diff(a, b, prefix=''):
    # Dotted paths where two parsed JSON documents differ, including added or removed keys.
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            name = prefix + '.' + key if prefix else key
            if key not in a or key not in b:
                out.append(name)
            else:
                out.extend(_s3x_diff(a[key], b[key], name))
        return out
    if type(a) is type(b) and a == b:
        return []
    return [prefix or '<root>']


def _s3x_unit():
    rc, out, _ = run(['/usr/bin/systemctl', 'show', '--all', '--no-pager', '-p', ','.join(S3X_SHOW_KEYS), NEW_UNIT], 15)
    _require(rc == 0, 'show_rc')
    unit = parse_kv(out.decode())
    _require(set(unit) == set(S3X_SHOW_KEYS) and unit['FragmentPath'] == UNIT_PATH and unit['Restart'] == 'no'
             and unit['NeedDaemonReload'] == 'no' and unit['NRestarts'] == '0', 'show_fields')
    return unit


def _s3x_effective(u, pkg, files, lease, forbidden, user):
    _require(sorted([UNIT_PATH] + u['DropInPaths'].split()) == sorted(files)
             and all(_read(_trusted(k)) == v for k, v in files.items())
             and u['WorkingDirectory'] == pkg and u['User'] == user and forbidden not in u['Environment']
             and u['ExecStart'].count('argv[]=') == 1
             and re.search(r'argv\[\]=/usr/bin/flock --no-fork -n ' + re.escape(lease) +
                           r' /[\w./-]+/node -r \./signer/dist/src/noWebSocket\.js \./resident-entry\.mjs ;',
                           u['ExecStart']) is not None
             and u['ExecStartPre'].count('argv[]=') == 1
             and 'argv[]=/usr/bin/sha256sum -c ' + pkg + '/MANIFEST.expected.sha256 ;' in u['ExecStartPre'],
             'effective_config')


def _s3x_live(ctx, pkg, pid, files):
    u = _s3x_unit()
    _s3x_effective(u, pkg, files, ctx['lease'], ctx['old'], ctx['user'])
    _require(int(u['MainPID']) == pid and _writers(ctx['uid'], ctx['lease']) == ({pid}, [pid]), 'writer')
    fresh = int(u['ExecMainStartTimestampMonotonic'])
    _require(u['ActiveState'] == 'active' and u['SubState'] == 'running' and int(u['ExecMainPID']) == pid
             and (fresh == ctx['started'] if pid == ctx['old_pid'] else fresh > ctx['started'])
             and os.readlink('/proc/%d/cwd' % pid) == pkg and _stat.S_ISDIR(os.lstat(ctx['lock']).st_mode)
             and all(_stat.S_ISSOCK(os.lstat(k).st_mode) for k in (ctx['challenge'], ctx['ops'])), 'live')
    owner = _json.loads(_read(ctx['lock'] + '/owner.json'))
    _require(owner['pid'] == pid and owner['ledger'] == ctx['state'], 'owner')


def _s3x_context(p, unit, old_pid, started):
    device, dropins = _site(p)
    root, paths = _paths(unit, device)
    state, projection, lease, challenge, ops = paths
    user = unit['User']
    uid = pwd.getpwnam(user).pw_uid
    _require(uid > 0 and old_pid > 1 and started >= 0, 'initial')
    lock = os.path.join(os.path.dirname(state), '.' + os.path.basename(state) + '.claim-writer-lock')
    old, new = _package(root, S3_OLD), _package(root, S3_NEW)
    configs = [UNIT_PATH] + unit['DropInPaths'].split()
    _require(len(set(configs)) == len(configs) and all(k.startswith(DROPIN_DIR + '/') for k in configs[1:]),
             'dropins')
    _require(_stat.S_ISREG(os.lstat(lease).st_mode), 'lease_type')
    lease_id = os.lstat(lease)
    _require(lease_id.st_nlink == 1 and lease_id.st_uid == uid and _stat.S_IMODE(lease_id.st_mode) == 0o640,
             'lease_owner')
    _release_set(configs, dropins)
    original = {path: _read(_trusted(path)) for path in configs}
    _prior_ok(original, old, *(_package(root, rev) for rev in (S3_EARLIER, S3_SECOND, S3_THIRD, S3_FOURTH,
                                                               S3_FIFTH, S3_SIXTH, S3_SEVENTH, S3_EIGHTH,
                                                               S3_NINTH)))
    return {'root': root, 'paths': paths, 'state': state, 'projection': projection, 'lease': lease,
            'challenge': challenge, 'ops': ops, 'lock': lock, 'user': user, 'uid': uid, 'old': old, 'new': new,
            'old_pid': old_pid, 'started': started, 'original': original}


def _s3x_after_stop(ctx, before, record):
    u = _s3x_unit()
    _require((u['ActiveState'], u['SubState'], u['Result'], u['ExecMainCode'], u['ExecMainStatus'])
             in S3X_EXIT_STATES, 'exit_state')
    old_pid, started = ctx['old_pid'], ctx['started']
    _require(u['MainPID'] == '0' and int(u['ExecMainPID']) == old_pid
             and int(u['ExecMainStartTimestampMonotonic']) == started
             and int(u['ExecMainExitTimestampMonotonic']) > started, 'exit_proof')
    _require(absent('/proc/%d' % old_pid), 'proc_alive')
    _require(_writers(ctx['uid'], ctx['lease']) == (set(), []), 'writer_left')
    after, _ = _s3x_snapshot(ctx['paths'])
    _require(_s3x_strip(after) == _s3x_strip(before), 'state_changed')
    _require(absent(ctx['ops']), 'ops_residue')
    lock_present = not absent(ctx['lock'])
    if lock_present:
        _require(_stat.S_ISDIR(os.lstat(ctx['lock']).st_mode)
                 and _json.loads(_read(ctx['lock'] + '/owner.json'))['pid'] == old_pid, 'owner_residue')
    record['lock_present'] = lock_present
    record['challenge_present'] = not absent(ctx['challenge'])
    record['exit_code'] = int(u['ExecMainCode'])
    record['exit_status'] = int(u['ExecMainStatus'])
    record['result'] = u['Result']


def _s3x_idle_unit(unit, old_pid):
    # Shared by S3A and S3T. The old unit is not running: ExecMainPID is the old PID, or 0 once systemd has
    # reaped it after a clean exit.
    _require(unit['ActiveState'] not in ('active', 'activating') and unit['MainPID'] == '0', 'unit_state')
    if int(unit['ExecMainPID']) == old_pid:
        return
    _require(int(unit['ExecMainPID']) == 0 and
             (unit['ActiveState'], unit['SubState'], unit['Result']) == ('inactive', 'dead', 'success'),
             'unit_state')


def _s3x_precheck(raw):
    # Run before the old unit is stopped. Each refusal here would otherwise halt the start stage at its ledger check.
    ledger = _json.loads(raw)
    control = ledger.get('signerControl')
    permit = control.get('permit') if isinstance(control, dict) else None
    _require(not (isinstance(permit, dict) and permit.get('status') == 'available'), 'permit_available')
    metrics = ledger.get('metrics', {})
    _require(isinstance(metrics, dict) and set(metrics) <= S3X_KNOWN_METRICS, 'metrics_key')
    for row in ledger.get('settleIntents') or []:
        if not isinstance(row, dict) or row.get('status') != 'broadcast':
            continue
        job = row.get('clJob')
        skipped = job.get('skippedRows') if isinstance(job, dict) else None
        keys = row.get('eventKeys')
        if not isinstance(skipped, list) or not skipped or not isinstance(keys, list) or not keys:
            continue
        terminal = {str(r.get('eventKey') or '').lower() for r in (job.get('paidRows') or []) + skipped}
        _require(not all(str(k or '').lower() in terminal for k in keys), 'intent_reclass')


def _s3x_stage_s3s(p, steps, record, mark):
    _s3x_params(p, 'S3S')
    unit = _unit()
    _require(int(unit['ExecMainStartTimestampMonotonic']) > 0, 'initial')
    ctx = _s3x_context(p, unit, int(unit['MainPID']), int(unit['ExecMainStartTimestampMonotonic']))
    _require(absent(S3_OVERRIDE), 'override_present')
    _verify_release(ctx['root'], S3_OLD)
    _verify_release(ctx['root'], S3_NEW)
    _s3x_live(ctx, ctx['old'], ctx['old_pid'], ctx['original'])
    before, before_data = _s3x_snapshot(ctx['paths'])
    steps.append('preflight_live')
    hold, peer = _hold()
    try:
        _held(peer)
        steps.append('unit_ref_held')
        _s3x_live(ctx, ctx['old'], ctx['old_pid'], ctx['original'])
        _require(_s3x_snapshot(ctx['paths'])[0] == before, 'preflight_changed')
        steps.append('preflight_stopped')
        _s3x_precheck(before_data['state'])
        steps.append('precheck_ok')
        record.update(before)
        record['old_pid'] = ctx['old_pid']
        mark['phase'] = 'after_stop'
        rc, _, _ = run(['/usr/bin/systemctl', 'stop', NEW_UNIT], 310)
        record['stop_rc'] = rc
        steps.append('stop_attempted')
        _s3x_after_stop(ctx, before, record)
        steps.append('exit_proven')
    finally:
        hold.close()
    return S3X_OK['S3S']


def _s3x_stage_s3a(p, steps, record, mark):
    _s3x_params(p, 'S3A')
    unit = _s3x_unit()
    _s3x_idle_unit(unit, p['old_pid'])
    ctx = _s3x_context(p, unit, p['old_pid'], int(unit['ExecMainStartTimestampMonotonic']))
    _require(absent('/proc/%d' % ctx['old_pid']), 'proc_alive')
    _require(_writers(ctx['uid'], ctx['lease']) == (set(), []), 'writer_left')
    _require(absent(S3_OVERRIDE), 'override_present')
    _require(absent(ctx['ops']), 'ops_present')
    snap, _ = _s3x_snapshot(ctx['paths'])
    _s3x_match_params(snap, p)
    fence = ctx['projection'] + '.fence'
    if not absent(fence):
        _require(_read(fence) == S3X_FENCE_MARK, 'fence_content')
    if not absent(ctx['lock']):
        _require(_json.loads(_read(ctx['lock'] + '/owner.json'))['pid'] == ctx['old_pid'], 'owner_residue')
    residues = []
    for name, path in (('fence', fence), ('lock', ctx['lock']), ('challenge', ctx['challenge'])):
        if not absent(path):
            residues.append((name, path))
    stamp = p['approval_ref'].split('-', 3)[3]
    archive_dirs = {}
    for name, path in residues:
        st = os.lstat(path)
        if _stat.S_ISREG(st.st_mode):
            digest = sha256_file(path)
        elif _stat.S_ISDIR(st.st_mode):
            digest = sha256_file(path + '/owner.json')
        elif _stat.S_ISSOCK(st.st_mode):
            digest = 'sock'
        else:
            _require(False, 'residue_type')
        parent = os.path.dirname(path)
        if parent not in archive_dirs:
            arch = os.path.join(parent, '.s57-archive-' + stamp)
            _require(not os.path.lexists(arch), 'archive_exists')
            os.mkdir(arch)
            archive_dirs[parent] = arch
        dest = os.path.join(archive_dirs[parent], os.path.basename(path))
        _require(not os.path.lexists(dest), 'archive_target')
        mark['phase'] = 'archive'
        os.rename(path, dest)
        moved = os.lstat(dest)
        _require(absent(path) and _stat.S_IFMT(moved.st_mode) == _stat.S_IFMT(st.st_mode), 'archive_move')
        if _stat.S_ISREG(st.st_mode):
            _require(sha256_file(dest) == digest, 'archive_digest')
        elif _stat.S_ISDIR(st.st_mode):
            _require(sha256_file(dest + '/owner.json') == digest, 'archive_digest')
        record['archive_' + name] = digest
        steps.append('archived_' + name)
    after, _ = _s3x_snapshot(ctx['paths'])
    _s3x_match_params(after, p)
    _require(_s3x_strip(after) == _s3x_strip(snap), 'in_place_changed')
    record.update(_s3x_strip(after))
    record['old_pid'] = ctx['old_pid']
    record['archived_count'] = len(residues)
    return S3X_OK['S3A']


def _s3x_same(a, b):
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) == \
        (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns)


def _s3x_stage_s3t(p, steps, record, mark):
    _s3x_params(p, 'S3T')
    unit = _s3x_unit()
    _s3x_idle_unit(unit, p['old_pid'])
    ctx = _s3x_context(p, unit, p['old_pid'], int(unit['ExecMainStartTimestampMonotonic']))
    fence = ctx['projection'] + '.fence'
    for path in (fence, ctx['lock'], ctx['challenge'], ctx['ops']):
        _require(absent(path), 'residue_left')
    _require(absent(S3_OVERRIDE), 'override_present')
    _require(absent('/proc/%d' % ctx['old_pid']), 'proc_alive')
    _require(_writers(ctx['uid'], ctx['lease']) == (set(), []), 'writer_left')
    snap, data = _s3x_snapshot(ctx['paths'])
    _s3x_match_params(snap, p)
    _verify_release(ctx['root'], S3_OLD)
    _verify_release(ctx['root'], S3_NEW)
    steps.append('preflight_ok')
    files = dict(ctx['original'])
    override = _override(ctx['new'])
    with open(S3_OVERRIDE, 'xb') as f:
        f.write(override)
        f.flush()
        os.fsync(f.fileno())
    _control('daemon-reload')
    _verify_release(ctx['root'], S3_NEW)
    files[S3_OVERRIDE] = override
    _s3x_effective(_s3x_unit(), ctx['new'], files, ctx['lease'], ctx['old'], ctx['user'])
    steps.append('override_written')
    side = ctx['state'] + '.withdraw-intents.jsonl'
    sidecar_sha = snap['sidecar_sha256']
    ledger_pre, projection_pre, audit_pre = data['state'], data['projection'], data['audit']
    mark['phase'] = 'after_start'
    rc, _, _ = run(['/usr/bin/systemctl', 'start', NEW_UNIT], 90)
    record['start_rc'] = rc
    _require(rc == 0, 'start_rc')
    new_pid = int(_s3x_unit()['MainPID'])
    _require(new_pid > 1 and new_pid != ctx['old_pid'], 'new_pid')
    record['new_pid'] = new_pid
    steps.append('started')
    deadline = time.monotonic() + S3_STARTUP_WAIT
    next_sidecar = 0.0
    while absent(ctx['ops']):
        _require(time.monotonic() < deadline, 'startup_wait')
        _require(int(_s3x_unit()['MainPID']) == new_pid, 'startup_pid')
        if time.monotonic() >= next_sidecar:
            _require(hashlib.sha256(_read(side)).hexdigest() == sidecar_sha, 'sidecar_moved')
            next_sidecar = time.monotonic() + 10
        time.sleep(0.2)
    _require(absent(fence), 'fence_left')
    steps.append('ops_up')
    warm = _status(ctx['ops'], new_pid, ctx['uid'], warm=True)
    record['sidecar_warm_ms'] = int(round(warm))
    _s3x_live(ctx, ctx['new'], new_pid, files)
    steps.append('status_live_ok')
    audit_now = _read(ctx['state'] + '.stop-audit.jsonl')
    _require(audit_now.startswith(audit_pre) and len(audit_now) > len(audit_pre), 'audit_prefix')
    extra = audit_now[len(audit_pre):]
    _require(extra.count(b'\n') == 1 and extra.endswith(b'\n'), 'audit_delta')
    row = _json.loads(extra)
    last = _json.loads(audit_pre.splitlines()[-1])
    _require(row.get('event') == 'startup.stop' and row.get('pid') == new_pid and row.get('stop') is True
             and row.get('stateSource') == 'file' and row.get('retiredPermit') is None
             and type(row.get('previousStop')) is bool and row.get('writerGeneration') != last.get('writerGeneration')
             and re.fullmatch('[0-9a-f]{32}', str(row.get('writerGeneration'))) is not None, 'startup_stop')
    record['previous_stop'] = row['previousStop']
    steps.append('audit_delta_ok')
    ledger_post = _json.loads(_read(ctx['state']))
    diffs = _s3x_diff(_json.loads(ledger_pre), ledger_post)
    _require(set(diffs) <= S3X_LEDGER_FIELDS and ledger_post['signerControl']['stop'] is True, 'ledger_fields')
    cursor_block = ledger_post['catchupPaidThrough']['block']
    metrics_post = ledger_post['metrics']
    _require(all(type(metrics_post.get(k)) is int and metrics_post.get(k) == cursor_block
                 for k in ('lastHistoryCursor', 'lastRealtimeCursor')), 'ledger_cursor')
    record['ledger_changed_fields'] = len(diffs)
    steps.append('ledger_fields_ok')
    projection_post = _json.loads(_read(ctx['projection']))
    _require(projection_post == {'version': 2, 'signerControl': {'stop': True}}
             and set(_s3x_diff(_json.loads(projection_pre), projection_post)) <= S3X_PROJECTION_FIELDS,
             'projection_fields')
    steps.append('projection_fields_ok')
    _require(hashlib.sha256(_read(side)).hexdigest() == sidecar_sha, 'sidecar_moved')
    _s3x_sidecar_bound(_read(side), ledger_post)
    steps.append('sidecar_unchanged')
    files_stat = (ctx['state'], side, ctx['projection'])
    baseline = tuple(os.lstat(k) for k in files_stat)
    until = time.monotonic() + 120
    while True:
        _require(all(_s3x_same(a, os.lstat(k)) for a, k in zip(baseline, files_stat)), 'continuity_stat')
        _require(absent(fence), 'continuity_fence')
        _status(ctx['ops'], new_pid, ctx['uid'], warm=True)
        _s3x_live(ctx, ctx['new'], new_pid, files)
        _require(_read(ctx['state'] + '.stop-audit.jsonl') == audit_now, 'continuity_audit')
        if time.monotonic() >= until:
            break
        time.sleep(min(10, max(0, until - time.monotonic())))
    steps.append('observed_120s')
    _verify_release(ctx['root'], S3_NEW)
    final, _ = _s3x_snapshot(ctx['paths'])
    for key, value in final.items():
        record['after_' + key] = value
    return S3X_OK['S3T']


def _s3x_halt_verdict(stage, phase):
    if stage == 'S3S':
        return 'HALTED_AFTER_STOP' if phase == 'after_stop' else 'HALTED_IN_PLACE'
    if stage == 'S3T':
        return 'HALTED_NEW_IN_STOP' if phase == 'after_start' else 'HALTED_IN_PLACE'
    return 'HALTED_IN_PLACE'


def _stage_s3x(raw):
    import fcntl
    stage = raw['stage']
    steps, record, mark = [], {}, {'phase': 'before'}
    handlers = {'S3S': _s3x_stage_s3s, 'S3A': _s3x_stage_s3a, 'S3T': _s3x_stage_s3t}
    verdict, reason = None, 'unknown'
    try:
        fd = os.open(_trusted(DROPIN_DIR), os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            verdict = handlers[stage](raw, steps, record, mark)
            reason = 'ok'
        finally:
            os.close(fd)
    except Halt as h:
        reason = h.code
    except Exception as exc:
        reason = 'uncertain_' + type(exc).__name__
    if verdict is None:
        verdict = _s3x_halt_verdict(stage, mark['phase'])
    print(_json.dumps({'stage': stage, 'verdict': verdict, 'steps': steps, 'reason': reason, 'record': record},
                      sort_keys=True, separators=(',', ':')))
    return 0 if verdict == S3X_OK[stage] else 3



def main(argv):
    global BUDGET
    if len(argv) != 2:
        print(_json.dumps({'schema': SCHEMA, 'tool_rev': TOOL_REV, 'verdict': 'FAIL', 'reason': 'usage'}))
        return 1
    signal.signal(signal.SIGTERM, _on_term)
    raw = None
    try:
        raw = _json.loads(argv[1])
        if isinstance(raw, dict) and raw.get('stage') in ('S3S', 'S3A', 'S3T'):
            return _stage_s3x(raw)
        if isinstance(raw, dict) and raw.get('stage') == 'S3':
            return _stage_s3(raw)
        p = validate_params(raw)
    except Halt as h:
        print(_json.dumps({'schema': SCHEMA, 'tool_rev': TOOL_REV, 'verdict': 'FAIL', 'reason': h.code}))
        return 1
    except Exception:
        print(_json.dumps({'schema': SCHEMA, 'tool_rev': TOOL_REV, 'verdict': 'FAIL', 'reason': 'params_unparseable'}))
        return 1
    steps, facts = [], {}
    stage = p['stage']
    BUDGET = Budget(B_BUDGET if stage == 'B' else P_BUDGET)
    try:
        verdict, rc = run_stage(p, steps, facts)
    except Halt as h:
        verdict, rc = ('HALTED_IN_PLACE', 3) if stage == 'B' and CTX.get('unit_installed') else ('FAIL', 1)
        steps.append({'id': 'HALT', 'result': 'FAIL', 'reason': h.code})
    except Exception as exc:
        verdict, rc = ('HALTED_IN_PLACE', 3) if stage == 'B' and CTX.get('unit_installed') else ('FAIL', 1)
        steps.append({'id': 'EXC', 'result': 'FAIL', 'reason': 'uncertain_%s' % type(exc).__name__})
    if CTX.get('dropin_installed') and not CTX.get('dropin_cleaned'):
        cleanup_dropin(steps, facts)
    out = {'schema': SCHEMA, 'tool_rev': TOOL_REV, 'stage': stage, 'verdict': verdict,
           'release_name': p['release_name'], 'state_file': p['state_file'],
           'params_binding': params_binding(p), 'budget_seconds': BUDGET_SECONDS(stage),
           'steps': steps, 'facts': _summary(facts)}
    print(_json.dumps(out, sort_keys=True, separators=(',', ':')))
    return rc


def BUDGET_SECONDS(stage):
    return B_BUDGET if stage == 'B' else P_BUDGET


if __name__ == '__main__':
    sys.exit(main(sys.argv))
