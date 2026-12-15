#!/usr/bin/env python3
"""Read-only verifier for suspended CL payment-line (S3) records.

Run as:
    python3 -I -B s3_readonly.py --unit UNIT --journal PATH --port PORT --chain-id CHAIN_ID

Prints exactly one JSON line made of fixed keys, fixed enums, booleans and
non-negative counts. It writes no files, runs only fixed system tools without
a shell, sends only whitelisted read-only JSON-RPC calls to the IPv4 loopback
address, and keeps stderr empty.
"""

import argparse
import http.client
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

SYSTEMCTL = "/usr/bin/systemctl"
JOURNALCTL = "/usr/bin/journalctl"
SUBPROCESS_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
SHOW_PROPS = ("MainPID", "InvocationID", "ExecMainStartTimestampMonotonic",
              "ActiveState", "SubState")

MAX_LINE = 1 << 20
MAX_JOURNAL_BYTES = 1 << 28
MAX_JOURNAL_LINES = 2000000
MAX_ROWS_PER_KEY = 4096
MAX_IDS = 256
MAX_CANDIDATES = 16
NEAR_START_US = 60 * 1000 * 1000
SHOW_TIMEOUT_S = 10
JOURNAL_TIMEOUT_S = 120
RPC_TIMEOUT_S = 5
MAX_RPC_BYTES = 1 << 20

UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:\.service)?")
INV_RE = re.compile(r"[0-9a-f]{32}")
DIGITS_RE = re.compile(r"[0-9]{1,20}")
ALERT_RE = re.compile(
    r"\[alert\] critical cl-line-s3:"
    r"(?P<rid>(?P<chain>[1-9][0-9]*):(?P<addr>0x[0-9a-f]{40}):(?P<nonce>0|[1-9][0-9]*))"
    r" CL payment line held: finalized nonce (?P<n>0|[1-9][0-9]*)"
    r" of (?P<sender>0x[0-9A-Fa-f]{40})"
    r" advanced without proof of our own replacement"
    r" \(record (?P<rid2>(?P=rid))\); S3 must prove the terminal outcome"
)
ID_RE = re.compile(r"([1-9][0-9]*):(0x[0-9a-f]{40}):(0|[1-9][0-9]*)")
HASH_RE = re.compile(r"0x[0-9a-fA-F]{64}")
ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}")
DATA_RE = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
QTY_RE = re.compile(r"0x[0-9a-fA-F]{1,64}")
DEC_RE = re.compile(r"0|[1-9][0-9]{0,77}")

ALLOWED_RPC = frozenset((
    "eth_chainId", "eth_getBlockByNumber", "eth_getTransactionCount",
    "eth_getTransactionByHash", "eth_getTransactionReceipt",
))
ROW_STATUSES = frozenset(("sent", "stuck", "mined", "reverted", "cancelled", "rejected"))
TERMINAL_ROW_STATUSES = frozenset(("mined", "reverted", "cancelled"))
EXPECTED_ROW_STATUS = {
    "terminal_success": "mined",
    "terminal_reverted": "reverted",
    "cancelled": "cancelled",
}
TERMINAL_OUTCOMES = frozenset(EXPECTED_ROW_STATUS)
OUTCOMES = ("terminal_success", "terminal_reverted", "cancelled", "unproven",
            "not_terminal", "no_record", "unknown")
REASONS = ("none", "null_evidence", "no_cancel", "not_finalized", "rpc_failed",
           "conflict", "invalid_shape", "no_record", "journal_unclean",
           "cancel_reverted", "chain_mismatch", "scan_limit")
PERSISTENCE = ("match", "mismatch", "not_applicable", "unknown")
HANDOFF = ("complete", "incomplete", "not_applicable", "unknown")
IDENTITY_FIELDS = ("chain", "from", "nonce", "to", "value", "data", "client", "idem")


class UsageError(Exception):
    """Bad arguments. The message is never printed."""


class QueryError(Exception):
    """A check could not be proven; `reason` is a fixed enum value."""

    def __init__(self, reason):
        super().__init__()
        self.reason = reason


def _need(ok):
    if not ok:
        raise QueryError("invalid_shape")


def _lower(value):
    return value.lower() if isinstance(value, str) else None


def _qty(value):
    if not isinstance(value, str) or QTY_RE.fullmatch(value) is None:
        raise QueryError("invalid_shape")
    return int(value, 16)


def _is_hash(value):
    return isinstance(value, str) and HASH_RE.fullmatch(value) is not None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # never echo argument values
        raise UsageError()


def parse_args(argv):
    parser = _Parser(add_help=False, allow_abbrev=False, prog="s3_readonly.py")
    parser.add_argument("--unit", required=True)
    parser.add_argument("--journal", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--chain-id", required=True, type=int)
    args = parser.parse_args(argv)
    if UNIT_RE.fullmatch(args.unit) is None:
        raise UsageError()
    if not 1 <= args.port <= 65535 or args.chain_id <= 0:
        raise UsageError()
    if not args.journal or "\x00" in args.journal:
        raise UsageError()
    return args


def _popen(argv, stderr=subprocess.PIPE):
    return subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr,
        env=SUBPROCESS_ENV, cwd="/", close_fds=True)


def read_instance(unit):
    """Return the identity of the unit's main process, or None if unknown."""
    try:
        proc = _popen([SYSTEMCTL, "show", "--no-pager",
                       "--property=" + ",".join(SHOW_PROPS), unit],
                      stderr=subprocess.DEVNULL)
    except OSError:
        return None
    try:
        out, _ = proc.communicate(timeout=SHOW_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return None
    if proc.returncode != 0 or len(out) > 4096:
        return None
    props = {}
    for line in out.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in SHOW_PROPS or key in props:
            return None
        props[key] = value
    if set(props) != set(SHOW_PROPS):
        return None
    if (DIGITS_RE.fullmatch(props["MainPID"]) is None
            or DIGITS_RE.fullmatch(props["ExecMainStartTimestampMonotonic"]) is None
            or INV_RE.fullmatch(props["InvocationID"]) is None):
        return None
    pid = int(props["MainPID"])
    start = int(props["ExecMainStartTimestampMonotonic"])
    if pid <= 0 or start <= 0:
        return None
    return {"pid": pid, "inv": props["InvocationID"], "start": start,
            "active": props["ActiveState"], "sub": props["SubState"]}


def _consume_entry(raw, unit_full, inst, chain_id, res):
    """Classify one journal line for this instance only."""
    try:
        entry = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        res["bad"] += 1
        return
    if not isinstance(entry, dict):
        res["bad"] += 1
        return
    if (entry.get("_SYSTEMD_INVOCATION_ID") != inst["inv"]
            or entry.get("_PID") != str(inst["pid"])
            or entry.get("_SYSTEMD_UNIT") != unit_full):
        return
    stamp = entry.get("__MONOTONIC_TIMESTAMP")
    if not isinstance(stamp, str) or DIGITS_RE.fullmatch(stamp) is None:
        res["bad"] += 1
        return
    ts = int(stamp)
    if ts < inst["start"]:
        return
    if ts <= inst["start"] + NEAR_START_US:
        res["near"] = True
    message = entry.get("MESSAGE")
    if not isinstance(message, str):
        res["bad"] += 1
        return
    if "[alert]" not in message or "cl-line-s3:" not in message:
        return
    match = ALERT_RE.fullmatch(message)
    if (match is None or match["rid2"] != match["rid"]
            or int(match["chain"]) != chain_id
            or int(match["nonce"]) != int(match["n"])
            or match["sender"].lower() != match["addr"]):
        res["conflicts"] += 1
        return
    key = (int(match["chain"]), match["addr"], int(match["nonce"]))
    res["keys"][key] = res["keys"].get(key, 0) + 1
    res["hits"] += 1


def scan_alerts(unit, inst, chain_id):
    """Stream this instance's current-boot journal and collect alert identities."""
    unit_full = unit if unit.endswith(".service") else unit + ".service"
    res = {"keys": {}, "hits": 0, "conflicts": 0, "bad": 0,
           "near": False, "complete": False, "stderr_clean": False}
    argv = [JOURNALCTL, "--no-pager", "--output=json", "--boot", "-u", unit,
            "_SYSTEMD_INVOCATION_ID=" + inst["inv"], "_PID=" + str(inst["pid"])]
    try:
        proc = _popen(argv)
    except OSError:
        return res
    deadline = time.monotonic() + JOURNAL_TIMEOUT_S
    lines = 0
    finished = False
    while time.monotonic() <= deadline:
        raw = proc.stdout.readline(MAX_LINE + 1)
        if not raw:
            finished = True
            break
        if len(raw) > MAX_LINE and not raw.endswith(b"\n"):
            break
        lines += 1
        if lines > MAX_JOURNAL_LINES:
            break
        _consume_entry(raw, unit_full, inst, chain_id, res)
    if not finished:
        proc.kill()
    try:
        rc = proc.wait(timeout=JOURNAL_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = -1
    err = proc.stderr.read(4096)
    res["complete"] = finished and rc == 0
    res["stderr_clean"] = finished and rc == 0 and not err
    proc.stdout.close()
    proc.stderr.close()
    return res


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def open_regular(path):
    """Open a regular file without following a final symlink; return (fd, identity)."""
    try:
        before = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(before.st_mode):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    current = os.fstat(fd)
    if (not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)):
        os.close(fd)
        return None
    return fd, _identity(current)


def file_unchanged(path, identity):
    try:
        now = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(now.st_mode) and _identity(now) == identity


def parse_row(raw):
    """Validate one JSONL transaction row; return a normalised dict or None."""
    try:
        obj = json.loads(raw.decode("utf-8"), parse_constant=int)  # NaN/Infinity -> ValueError
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    try:
        row_id = obj["id"]
        chain = obj["chainId"]
        sender = obj["from"]
        target = obj["to"]
        nonce = obj["nonce"]
        value = obj["value"]
        data = obj["data"]
        tx_hash = obj["hash"]
        hashes = obj["hashes"]
        status = obj["status"]
        client = obj["client"]
    except KeyError:
        return None
    has_idem = "idempotencyKey" in obj
    idem = obj.get("idempotencyKey")
    cancel = obj.get("cancel")
    handoff = obj.get("clHandoffComplete")
    if (not isinstance(row_id, str) or not _is_int(chain)
            or not _is_int(nonce) or nonce < 0
            or not isinstance(sender, str) or ADDR_RE.fullmatch(sender) is None
            or not isinstance(target, str) or ADDR_RE.fullmatch(target) is None
            or not isinstance(value, str) or DEC_RE.fullmatch(value) is None
            or not isinstance(data, str) or DATA_RE.fullmatch(data) is None
            or not _is_hash(tx_hash)
            or not isinstance(hashes, list) or not all(_is_hash(h) for h in hashes)
            or not isinstance(status, str) or status not in ROW_STATUSES
            or not isinstance(client, str)
            or (has_idem and (not isinstance(idem, str) or not idem))
            or (handoff is not None and not isinstance(handoff, bool))):
        return None
    cancel_hash = None
    if cancel is not None:
        if not isinstance(cancel, dict) or not _is_hash(cancel.get("hash")):
            return None
        cancel_hash = cancel["hash"].lower()
    return {
        "id": row_id, "chain": chain, "from": sender.lower(), "to": target.lower(),
        "nonce": nonce, "value": int(value), "data": data.lower(),
        "hash": tx_hash.lower(), "hashes": [h.lower() for h in hashes],
        "cancel": cancel_hash, "status": status, "client": client, "idem": idem,
        "reserved": obj.get("clReservation") not in (None, False),
        "handoff": handoff,
    }


def scan_rows(fd, keys):
    """Stream the transaction JSONL; keep only rows for the alert keys.

    Returns (rows_by_key, clean, conflicting_keys). Any bad, truncated or
    oversized line makes the scan unclean.
    """
    rows = {key: [] for key in keys}
    conflicts = set()
    ticket_state = {}
    ident_first = {}
    max_tickets = 131072
    ticket_types = ("cl_ticket_observed", "cl_ticket_attempt_begin",
                    "cl_ticket_attempt_no_signature", "cl_ticket_attempt_signing",
                    "cl_ticket_attempt_signed")

    def reservation_identity(obj):
        """Stable identity of a target row's reservation; ValueError on any anomaly."""
        def text(value):
            if not isinstance(value, str) or not value:
                raise ValueError("empty or non-string")
            return value

        if "clReservation" in obj:
            res = obj["clReservation"]
            if not isinstance(res, dict) or res.get("client") != obj["client"]:
                raise ValueError("bad reservation")
            res_id = (text(res.get("paymentKey")), text(res.get("fingerprint")),
                      text(res["childId"]) if "childId" in res else None)
        else:
            res_id = None
        top = text(obj["clPaymentFingerprint"]) if "clPaymentFingerprint" in obj else None
        if res_id is not None and top is not None and top != res_id[1]:
            raise ValueError("top-level fingerprint mismatch")
        retry = text(res["legacyRetryOf"]) if "clReservation" in obj and "legacyRetryOf" in res else None
        return (obj["client"], res_id, top, retry)

    clean = True
    total = 0
    with os.fdopen(fd, "rb") as handle:
        while True:
            raw = handle.readline(MAX_LINE + 1)
            if not raw:
                break
            total += len(raw)
            if total > MAX_JOURNAL_BYTES or (len(raw) > MAX_LINE and not raw.endswith(b"\n")):
                return rows, False, conflicts
            if not raw.endswith(b"\n"):
                clean = False
                continue
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw.decode("utf-8"), parse_constant=int)
            except (UnicodeDecodeError, ValueError):
                clean = False
                continue
            if not isinstance(obj, dict):
                clean = False
                continue
            if obj.get("type") in ticket_types and "id" not in obj:
                # Legit tickets carry no id and never match a transaction; they are
                # checked only against bounded local state.
                if (not all(isinstance(obj.get(f), str) for f in
                            ("client", "ticketRef", "paymentKey",
                             "requestFingerprint", "trackingId"))
                        or not obj["trackingId"]
                        or (obj["type"] == "cl_ticket_observed"
                            and not isinstance(obj.get("legacyHistory"), bool))):
                    clean = False
                    continue
                tkey = (obj["client"], obj["ticketRef"])
                ident = (obj["trackingId"], obj["paymentKey"], obj["requestFingerprint"])
                st = ticket_state.get(tkey)
                if obj["type"] == "cl_ticket_observed":
                    if st is None:
                        if len(ticket_state) >= max_tickets:
                            return rows, False, conflicts
                        ticket_state[tkey] = {"ident": ident, "attempts": {}}
                    else:
                        clean = False
                    continue
                attempt = obj.get("attempt")
                if (st is None or st["ident"] != ident or not _is_int(attempt)
                        or not 0 < attempt <= 2 ** 53 - 1):
                    clean = False
                    continue
                stages = st["attempts"]
                stage = stages.get(attempt)
                if obj["type"] == "cl_ticket_attempt_begin":
                    ok = attempt == len(stages) + 1
                    if ok:
                        stages[attempt] = "open"
                else:
                    before, after = {
                        "cl_ticket_attempt_signing": (("open",), "signing"),
                        "cl_ticket_attempt_signed": (("open", "signing"), "signed"),
                        "cl_ticket_attempt_no_signature": (("open",), "no_signature"),
                    }[obj["type"]]
                    ok = stage in before
                    if ok:
                        stages[attempt] = after
                if not ok:
                    clean = False
                continue
            if not all(isinstance(obj.get(f), str) for f in ("id", "client", "status", "hash")):
                clean = False
                continue
            hit = set()
            found = ID_RE.fullmatch(obj["id"])
            if found is not None:
                hit.add((int(found[1]), found[2], int(found[3])))
            sender = obj.get("from")
            if isinstance(sender, str) and _is_int(obj.get("chainId")) and _is_int(obj.get("nonce")):
                hit.add((obj["chainId"], sender.lower(), obj["nonce"]))
            hit = {k for k in hit if k in rows}
            if not hit:
                continue
            row = parse_row(raw)
            ok = row is not None
            if ok:
                found = ID_RE.fullmatch(row["id"])
                ok = (found is not None
                      and (int(found[1]), found[2], int(found[3]))
                      == (row["chain"], row["from"], row["nonce"]))
            if not ok or (row["chain"], row["from"], row["nonce"]) not in rows:
                clean = False
                conflicts.update(hit)
                continue
            key = (row["chain"], row["from"], row["nonce"])
            if len(rows[key]) >= MAX_ROWS_PER_KEY:
                return rows, False, conflicts
            try:
                ident = reservation_identity(obj)
            except ValueError:
                ident = None
            if ident is None or ident_first.setdefault(key, ident) != ident:
                conflicts.add(key)
            rows[key].append(row)
    return rows, clean, conflicts


class Rpc:
    """Loopback-only JSON-RPC client: whitelisted methods, one connection per call, no redirects."""

    def __init__(self, port):
        self.host = str(ipaddress.IPv4Address(2130706433))
        if not ipaddress.ip_address(self.host).is_loopback:
            raise UsageError()
        self.port = port
        self.next_id = 1

    def call(self, method, params):
        if method not in ALLOWED_RPC:
            raise QueryError("rpc_failed")
        request_id = self.next_id
        self.next_id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": request_id,
                              "method": method, "params": params}).encode("utf-8")
        conn = http.client.HTTPConnection(self.host, self.port, timeout=RPC_TIMEOUT_S)
        data = None
        try:
            conn.request("POST", "/", body=payload,
                         headers={"Content-Type": "application/json", "Connection": "close"})
            response = conn.getresponse()
            if response.status == 200:
                data = response.read(MAX_RPC_BYTES + 1)
        except (OSError, http.client.HTTPException, ValueError):
            raise QueryError("rpc_failed") from None
        finally:
            conn.close()
        if data is None or len(data) > MAX_RPC_BYTES:
            raise QueryError("rpc_failed")
        try:
            reply = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise QueryError("rpc_failed") from None
        if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
                or type(reply.get("id")) is not int or reply["id"] != request_id
                or "error" in reply
                or "result" not in reply):
            raise QueryError("rpc_failed")
        return reply["result"]


def chain_state(rpc, chain_id):
    """Prove the chain id and read the finalized block number."""
    ctx = SimpleNamespace(rpc=rpc, chain_ok=False, chain_reason="rpc_failed",
                          fin_num=None, fin_reason="rpc_failed", rows_clean=False)
    try:
        if _qty(rpc.call("eth_chainId", [])) != chain_id:
            ctx.chain_reason = "chain_mismatch"
            return ctx
        ctx.chain_ok = True
        ctx.chain_reason = "none"
    except QueryError as exc:
        ctx.chain_reason = exc.reason
        return ctx
    try:
        block = rpc.call("eth_getBlockByNumber", ["finalized", False])
        _need(isinstance(block, dict))
        number = block.get("number")
        _need(isinstance(number, str)
              and re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", number) is not None)
        _need(_is_hash(block.get("hash")))
        ctx.fin_num = _qty(number)
        ctx.fin_reason = "none"
    except QueryError as exc:
        ctx.fin_reason = exc.reason
    return ctx


def _check_candidate(rpc, role, tx_hash, key, last, fin_num):
    """Return 'success', 'reverted', 'null' or 'not_finalized' for one tx hash.

    Any identity, shape or canonical-block mismatch raises QueryError.
    """
    chain, addr, nonce = key
    tx = rpc.call("eth_getTransactionByHash", [tx_hash])
    if tx is None:
        if rpc.call("eth_getTransactionReceipt", [tx_hash]) is None:
            return "null"
        raise QueryError("invalid_shape")
    _need(isinstance(tx, dict))
    if role == "orig":
        want_to, want_value, want_input = last["to"], last["value"], last["data"]
    else:
        want_to, want_value, want_input = addr, 0, "0x"
    _need(_lower(tx.get("hash")) == tx_hash)
    _need(_lower(tx.get("from")) == addr)
    _need(_qty(tx.get("nonce")) == nonce)
    _need(_qty(tx.get("chainId")) == chain)
    _need(_lower(tx.get("to")) == want_to)
    _need(_qty(tx.get("value")) == want_value)
    _need(_lower(tx.get("input")) == want_input)
    if tx.get("blockNumber") is None:
        return "not_finalized"
    block_number = _qty(tx.get("blockNumber"))
    if block_number > fin_num:
        return "not_finalized"
    block_hash = _lower(tx.get("blockHash"))
    _need(block_hash is not None and _is_hash(block_hash))
    receipt = rpc.call("eth_getTransactionReceipt", [tx_hash])
    if receipt is None:
        return "null"
    _need(isinstance(receipt, dict))
    _need(_lower(receipt.get("transactionHash")) == tx_hash)
    _need(_lower(receipt.get("from")) == addr)
    _need(_lower(receipt.get("to")) == want_to)
    _need(_qty(receipt.get("blockNumber")) == block_number)
    _need(_lower(receipt.get("blockHash")) == block_hash)
    status = _qty(receipt.get("status"))
    _need(status in (0, 1))
    block = rpc.call("eth_getBlockByNumber", [hex(block_number), False])
    _need(isinstance(block, dict))
    _need(_lower(block.get("hash")) == block_hash)
    _need(_qty(block.get("number")) == block_number)
    return "success" if status == 1 else "reverted"


def _check_chain(key, rows, ctx):
    """Return (outcome, reason, winner) where winner is (role, hash) or None."""
    _chain, addr, nonce = key
    last = rows[-1]
    originals = []
    cancels = []
    for row in rows:
        for tx_hash in [row["hash"]] + row["hashes"]:
            if tx_hash not in originals:
                originals.append(tx_hash)
        if row["cancel"] is not None and row["cancel"] not in cancels:
            cancels.append(row["cancel"])
    if set(originals) & set(cancels):
        return "unknown", "conflict", None
    if len(originals) + len(cancels) > MAX_CANDIDATES:
        return "unknown", "scan_limit", None
    nonce_final = _qty(ctx.rpc.call("eth_getTransactionCount", [addr, "finalized"]))
    advanced = nonce_final > nonce
    states = []
    for tx_hash in originals:
        states.append(("orig", tx_hash,
                       _check_candidate(ctx.rpc, "orig", tx_hash, key, last, ctx.fin_num)))
    for tx_hash in cancels:
        states.append(("cancel", tx_hash,
                       _check_candidate(ctx.rpc, "cancel", tx_hash, key, last, ctx.fin_num)))
    mined = [item for item in states if item[2] in ("success", "reverted")]
    if len(mined) > 1:
        return "unknown", "conflict", None
    if mined:
        if not advanced:
            return "unknown", "chain_mismatch", None
        role, tx_hash, state = mined[0]
        if role == "orig":
            outcome = "terminal_success" if state == "success" else "terminal_reverted"
            return outcome, "none", ("orig", tx_hash)
        if state == "success":
            return "cancelled", "none", ("cancel", tx_hash)
        return "unknown", "cancel_reverted", ("cancel", tx_hash)
    if not advanced:
        return "not_terminal", "not_finalized", None
    if any(item[2] == "null" for item in states):
        reason = "null_evidence"
    elif not cancels:
        reason = "no_cancel"
    else:
        reason = "not_finalized"
    return "unproven", reason, None


def _identity_conflict(rows):
    first = rows[0]
    return any(row[field] != first[field] for row in rows[1:] for field in IDENTITY_FIELDS)


def _terminal_conflict(rows):
    terminal = set()
    seen_terminal = False
    for row in rows:
        if row["status"] in TERMINAL_ROW_STATUSES:
            seen_terminal = True
            win = row["cancel"] if row["status"] == "cancelled" else row["hash"]
            terminal.add((row["status"], win))
        elif seen_terminal:
            return True
    return len(terminal) > 1


def _handoff_of(last):
    if not last["reserved"]:
        return "not_applicable"
    if last["handoff"] is True:
        return "complete"
    if last["handoff"] is False:
        return "incomplete"
    return "unknown"


def _persistence_of(last, outcome, winner):
    if outcome in TERMINAL_OUTCOMES:
        if last["status"] != EXPECTED_ROW_STATUS[outcome]:
            return "mismatch"
        role, tx_hash = winner
        persisted = last["cancel"] if role == "cancel" else last["hash"]
        return "match" if persisted == tx_hash else "mismatch"
    if outcome in ("unproven", "not_terminal"):
        return "mismatch" if last["status"] in TERMINAL_ROW_STATUSES else "not_applicable"
    return "unknown"


def _result(outcome, reason, persistence, handoff):
    return {"outcome": outcome, "reason": reason,
            "persistence": persistence, "handoff": handoff}


def evaluate_key(key, rows, id_conflict, ctx):
    if not rows:
        if id_conflict:
            return _result("unknown", "conflict", "unknown", "unknown")
        if ctx.rows_clean:
            return _result("no_record", "no_record", "unknown", "unknown")
        return _result("unknown", "journal_unclean", "unknown", "unknown")
    last = rows[-1]
    handoff = _handoff_of(last)
    if id_conflict or _identity_conflict(rows) or _terminal_conflict(rows):
        return _result("unknown", "conflict", "unknown", "unknown")
    if not ctx.chain_ok:
        return _result("unknown", ctx.chain_reason, "unknown", handoff)
    if ctx.fin_num is None:
        return _result("unknown", ctx.fin_reason, "unknown", handoff)
    try:
        outcome, reason, winner = _check_chain(key, rows, ctx)
    except QueryError as exc:
        return _result("unknown", exc.reason, "unknown", handoff)
    if outcome == "conflict" or reason == "conflict":
        return _result("unknown", "conflict", "unknown", "unknown")
    if outcome in TERMINAL_OUTCOMES and not ctx.rows_clean:
        outcome, reason = "unknown", "journal_unclean"
    return _result(outcome, reason, _persistence_of(last, outcome, winner), handoff)


def build_summary(status, instance, file_state, coverage, stats, rpc_chain, rpc_fin, results):
    outcomes = dict.fromkeys(OUTCOMES, 0)
    reasons = dict.fromkeys(REASONS, 0)
    persistence = dict.fromkeys(PERSISTENCE, 0)
    handoff = dict.fromkeys(HANDOFF, 0)
    for item in results:
        outcomes[item["outcome"]] += 1
        reasons[item["reason"]] += 1
        persistence[item["persistence"]] += 1
        handoff[item["handoff"]] += 1
    return {
        "status": status,
        "instance_state": instance,
        "journal_file_state": file_state,
        "coverage": coverage,
        "alert_lines": stats["hits"],
        "unique_alerts": stats["unique"],
        "duplicate_alert_hits": stats["hits"] - stats["unique"],
        "alert_format_conflicts": stats["conflicts"],
        "journal_bad_entries": stats["bad"],
        "journal_scan_clean": stats["scan_clean"],
        "jsonl_scan_clean": stats["rows_clean"],
        "rpc_chain_ok": rpc_chain,
        "rpc_finalized_ok": rpc_fin,
        "outcomes": outcomes,
        "reasons": reasons,
        "persistence": persistence,
        "handoff": handoff,
        "release_decision": "not_granted",
    }


def fallback_summary(status, instance):
    stats = {"hits": 0, "unique": 0, "conflicts": 0, "bad": 0,
             "scan_clean": False, "rows_clean": False}
    return build_summary(status, instance, "unverifiable", "unknown",
                         stats, False, False, [])


def verify(args):
    marker = os.fspath(args.journal) + ".cl-fence-unknown"

    def marker_absent():
        try:
            os.lstat(marker)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return False

    marker_before = marker_absent()
    before = read_instance(args.unit)
    if before is None or before["active"] != "active" or before["sub"] != "running":
        return fallback_summary("ok", "unverifiable")

    scan = scan_alerts(args.unit, before, args.chain_id)
    keys = scan["keys"]
    stats = {
        "hits": scan["hits"],
        "unique": len(keys),
        "conflicts": scan["conflicts"],
        "bad": scan["bad"],
        "scan_clean": (scan["complete"] and scan["stderr_clean"]
                       and scan["bad"] == 0 and scan["conflicts"] == 0),
        "rows_clean": True,
    }
    file_state = "stable" if keys else "unverifiable"
    if not keys:
        stats["rows_clean"] = False
    rpc_chain = rpc_fin = False
    results = []
    if len(keys) > MAX_IDS:
        stats["rows_clean"] = False
        file_state = "unverifiable"
        results = [_result("unknown", "scan_limit", "unknown", "unknown") for _ in keys]
    elif keys:
        identity = None
        rows, conflicts = {}, set()
        opened = open_regular(args.journal)
        if opened is None:
            file_state = "unverifiable"
            stats["rows_clean"] = False
        else:
            fd, identity = opened
            rows, stats["rows_clean"], conflicts = scan_rows(fd, keys)
        ctx = chain_state(Rpc(args.port), args.chain_id)
        ctx.rows_clean = stats["rows_clean"]
        rpc_chain = ctx.chain_ok
        rpc_fin = ctx.fin_num is not None
        results = [evaluate_key(key, rows.get(key, []), key in conflicts, ctx)
                   for key in sorted(keys)]
        if identity is not None and not file_unchanged(args.journal, identity):
            file_state = "changed"

    after = read_instance(args.unit)
    if after is None:
        instance_state = "unverifiable"
    elif after != before:
        instance_state = "changed"
    else:
        instance_state = "stable"
    marker_ok = marker_before and marker_absent()
    degraded = (not marker_ok or not stats["scan_clean"]
                or not stats["rows_clean"] or instance_state != "stable"
                or file_state != "stable")
    if degraded and len(keys) <= MAX_IDS:
        results = [_result("unknown", "journal_unclean", "unknown", "unknown") for _ in keys]
    # near/scan_clean only bound the visible scope; no continuous proof exists here.
    summary = build_summary("ok", instance_state, file_state, "unknown",
                            stats, rpc_chain, rpc_fin, results)
    return summary


def emit(summary):
    sys.stdout.write(json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main(argv):
    try:
        args = parse_args(argv)
    except UsageError:
        emit(fallback_summary("usage_error", "unverifiable"))
        return 2
    try:
        summary = verify(args)
    except Exception:  # never echo exception text or stack
        emit(fallback_summary("internal_error", "unverifiable"))
        return 1
    emit(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
