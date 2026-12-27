#!/usr/bin/env python3
"""Live differential test suite comparing SongYZZZ/moon-ssz against Ethereum's official
Python `remerkleable` reference library across SSZ encoding, decoding, HashTreeRoot,
Single-Proofs, Multi-Proofs, and malformed SSZ rejection.
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from remerkleable.basic import boolean, uint8, uint16, uint32, uint64, uint128, uint256
from remerkleable.bitfields import Bitlist, Bitvector
from remerkleable.byte_arrays import ByteList, ByteVector, Bytes4, Bytes32, Bytes48, Bytes96

Bytes20 = ByteVector[20]
from remerkleable.complex import Container, List as SszList, Vector as SszVector
from remerkleable.union import Union as SszUnion

ROOT = Path(__file__).resolve().parent.parent


def find_moon_exe() -> str:
    env_bin = os.environ.get("MOON_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    exe_name = "moon.exe" if os.name == "nt" else "moon"
    moon_home = os.environ.get("MOON_HOME")
    if moon_home:
        candidate = Path(moon_home) / "bin" / exe_name
        if candidate.is_file():
            return str(candidate)
    found = shutil.which(exe_name) or shutil.which("moon")
    if found:
        return found
    default_home = Path.home() / ".moon" / "bin" / exe_name
    if default_home.is_file():
        return str(default_home)
    raise RuntimeError("Could not locate moon executable (set MOON_BIN or MOON_HOME, or add moon to PATH)")


def build_native_cli() -> list[str]:
    moon_exe = find_moon_exe()
    env = os.environ.copy()
    subprocess.run(
        [moon_exe, "build", "--target", "native"],
        cwd=ROOT,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    exe_name = "main.exe" if os.name == "nt" else "main"
    candidate = ROOT / "_build" / "native" / "debug" / "build" / "cmd" / "main" / exe_name
    if candidate.is_file():
        return [str(candidate)]
    return [moon_exe, "run", "cmd/main", "--target", "native", "--"]


CLI_CMD: list[str] = []


def run_cli(*args: str) -> dict[str, Any]:
    env = os.environ.copy()
    proc = subprocess.run(
        [*CLI_CMD, *args],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(
            f"Empty CLI output for args={args!r} (rc={proc.returncode}, stderr={proc.stderr!r})"
        )
    return json.loads(lines[-1])


# --- Independent Python Ethereum Spec Merkle Proof Verifier ---
def sha256_pair_py(a: bytes, b: bytes) -> bytes:
    assert len(a) == 32 and len(b) == 32
    return hashlib.sha256(a + b).digest()


def py_get_branch_indices(g: int) -> list[int]:
    out = []
    cur = g
    while cur > 1:
        out.append(cur ^ 1)
        cur >>= 1
    return out


def py_get_path_indices(g: int) -> list[int]:
    out = []
    cur = g
    while cur > 1:
        out.append(cur)
        cur >>= 1
    return out


def py_get_helper_indices(indices: list[int]) -> list[int]:
    all_helpers: set[int] = set()
    all_paths: set[int] = set()
    for idx in indices:
        all_helpers.update(py_get_branch_indices(idx))
        all_paths.update(py_get_path_indices(idx))
    return sorted(all_helpers.difference(all_paths), reverse=True)


def py_calculate_merkle_root(leaf: bytes, branch: list[bytes], gindex: int) -> bytes:
    cur = leaf
    for i, sib in enumerate(branch):
        if (gindex >> i) & 1:
            cur = sha256_pair_py(sib, cur)
        else:
            cur = sha256_pair_py(cur, sib)
    return cur


def py_calculate_multi_merkle_root(
    leaves: list[bytes], helpers: list[bytes], indices: list[int]
) -> bytes:
    helper_indices = py_get_helper_indices(indices)
    assert len(helpers) == len(helper_indices), (
        f"helper count mismatch: got {len(helpers)}, expected {len(helper_indices)}"
    )
    objects: dict[int, bytes] = {}
    for idx, leaf in zip(indices, leaves):
        objects[idx] = leaf
    for idx, h in zip(helper_indices, helpers):
        objects[idx] = h
    active = set(objects.keys())
    while True:
        candidates = [k for k in active if k > 1]
        if not candidates:
            break
        k = max(candidates)
        sib = k ^ 1
        parent = k >> 1
        left = objects[k] if k % 2 == 0 else objects[sib]
        right = objects[sib] if k % 2 == 0 else objects[k]
        objects[parent] = sha256_pair_py(left, right)
        active.discard(k)
        active.discard(sib)
        active.add(parent)
    return objects[1]


# --- Ethereum Consensus Container Definitions for remerkleable ---
class Checkpoint(Container):
    epoch: uint64
    root: Bytes32


class Fork(Container):
    previous_version: Bytes4
    current_version: Bytes4
    epoch: uint64


class Eth1Data(Container):
    deposit_root: Bytes32
    deposit_count: uint64
    block_hash: Bytes32


class BeaconBlockHeader(Container):
    slot: uint64
    proposer_index: uint64
    parent_root: Bytes32
    state_root: Bytes32
    body_root: Bytes32


class AttestationData(Container):
    slot: uint64
    index: uint64
    beacon_block_root: Bytes32
    source: Checkpoint
    target: Checkpoint


class Withdrawal(Container):
    index: uint64
    validator_index: uint64
    address: Bytes20
    amount: uint64


class DepositData(Container):
    pubkey: Bytes48
    withdrawal_credentials: Bytes32
    amount: uint64
    signature: Bytes96


class SyncAggregate(Container):
    sync_committee_bits: Bitvector[512]
    sync_committee_signature: Bytes96


class SignedBeaconBlockHeader(Container):
    message: BeaconBlockHeader
    signature: Bytes96


class Validator(Container):
    pubkey: Bytes48
    withdrawal_credentials: Bytes32
    effective_balance: uint64
    slashed: boolean
    activation_eligibility_epoch: uint64
    activation_epoch: uint64
    exit_epoch: uint64
    withdrawable_epoch: uint64


class ExecutionPayloadHeader(Container):
    parent_hash: Bytes32
    fee_recipient: Bytes20
    state_root: Bytes32
    receipts_root: Bytes32
    logs_bloom: ByteVector[256]
    prev_randao: Bytes32
    block_number: uint64
    gas_limit: uint64
    gas_used: uint64
    timestamp: uint64
    extra_data: ByteList[32]
    base_fee_per_gas: uint256
    block_hash: Bytes32
    transactions_root: Bytes32
    withdrawals_root: Bytes32


class MixedVarContainer(Container):
    tag: uint16
    blob: ByteList[64]
    flag: boolean
    nums: SszList[uint32, 16]
    bits: Bitlist[32]


class UnionHolder(Container):
    id: uint64
    payload: SszUnion[None, uint32, ByteList[32], Checkpoint]


class NestedState(Container):
    slot: uint64
    fork: Fork
    validators: SszList[Validator, 16]
    withdrawals: SszList[Withdrawal, 16]
    extra: ByteList[64]


# --- Schema JSON builders matching moon-ssz schema_dsl.mbt ---
SCHEMA_CHECKPOINT = {
    "kind": "container",
    "name": "Checkpoint",
    "fields": [{"name": "epoch", "type": "uint64"}, {"name": "root", "type": "bytes32"}],
}
SCHEMA_FORK = {
    "kind": "container",
    "name": "Fork",
    "fields": [
        {"name": "previous_version", "type": {"kind": "byte_vector", "length": 4}},
        {"name": "current_version", "type": {"kind": "byte_vector", "length": 4}},
        {"name": "epoch", "type": "uint64"},
    ],
}
SCHEMA_ETH1DATA = {
    "kind": "container",
    "name": "Eth1Data",
    "fields": [
        {"name": "deposit_root", "type": "bytes32"},
        {"name": "deposit_count", "type": "uint64"},
        {"name": "block_hash", "type": "bytes32"},
    ],
}
SCHEMA_HEADER = {
    "kind": "container",
    "name": "BeaconBlockHeader",
    "fields": [
        {"name": "slot", "type": "uint64"},
        {"name": "proposer_index", "type": "uint64"},
        {"name": "parent_root", "type": "bytes32"},
        {"name": "state_root", "type": "bytes32"},
        {"name": "body_root", "type": "bytes32"},
    ],
}
SCHEMA_ATTESTATION_DATA = {
    "kind": "container",
    "name": "AttestationData",
    "fields": [
        {"name": "slot", "type": "uint64"},
        {"name": "index", "type": "uint64"},
        {"name": "beacon_block_root", "type": "bytes32"},
        {"name": "source", "type": SCHEMA_CHECKPOINT},
        {"name": "target", "type": SCHEMA_CHECKPOINT},
    ],
}
SCHEMA_WITHDRAWAL = {
    "kind": "container",
    "name": "Withdrawal",
    "fields": [
        {"name": "index", "type": "uint64"},
        {"name": "validator_index", "type": "uint64"},
        {"name": "address", "type": {"kind": "byte_vector", "length": 20}},
        {"name": "amount", "type": "uint64"},
    ],
}
SCHEMA_DEPOSIT_DATA = {
    "kind": "container",
    "name": "DepositData",
    "fields": [
        {"name": "pubkey", "type": "bytes48"},
        {"name": "withdrawal_credentials", "type": "bytes32"},
        {"name": "amount", "type": "uint64"},
        {"name": "signature", "type": "bytes96"},
    ],
}
SCHEMA_SYNC_AGGREGATE = {
    "kind": "container",
    "name": "SyncAggregate",
    "fields": [
        {"name": "sync_committee_bits", "type": {"kind": "bitvector", "length": 512}},
        {"name": "sync_committee_signature", "type": "bytes96"},
    ],
}
SCHEMA_SIGNED_HEADER = {
    "kind": "container",
    "name": "SignedBeaconBlockHeader",
    "fields": [
        {"name": "message", "type": SCHEMA_HEADER},
        {"name": "signature", "type": "bytes96"},
    ],
}
SCHEMA_VALIDATOR = {
    "kind": "container",
    "name": "Validator",
    "fields": [
        {"name": "pubkey", "type": "bytes48"},
        {"name": "withdrawal_credentials", "type": "bytes32"},
        {"name": "effective_balance", "type": "uint64"},
        {"name": "slashed", "type": "bool"},
        {"name": "activation_eligibility_epoch", "type": "uint64"},
        {"name": "activation_epoch", "type": "uint64"},
        {"name": "exit_epoch", "type": "uint64"},
        {"name": "withdrawable_epoch", "type": "uint64"},
    ],
}
SCHEMA_EXEC_HEADER = {
    "kind": "container",
    "name": "ExecutionPayloadHeader",
    "fields": [
        {"name": "parent_hash", "type": "bytes32"},
        {"name": "fee_recipient", "type": {"kind": "byte_vector", "length": 20}},
        {"name": "state_root", "type": "bytes32"},
        {"name": "receipts_root", "type": "bytes32"},
        {"name": "logs_bloom", "type": {"kind": "byte_vector", "length": 256}},
        {"name": "prev_randao", "type": "bytes32"},
        {"name": "block_number", "type": "uint64"},
        {"name": "gas_limit", "type": "uint64"},
        {"name": "gas_used", "type": "uint64"},
        {"name": "timestamp", "type": "uint64"},
        {"name": "extra_data", "type": {"kind": "byte_list", "limit": 32}},
        {"name": "base_fee_per_gas", "type": "uint256"},
        {"name": "block_hash", "type": "bytes32"},
        {"name": "transactions_root", "type": "bytes32"},
        {"name": "withdrawals_root", "type": "bytes32"},
    ],
}
SCHEMA_MIXED_VAR = {
    "kind": "container",
    "name": "MixedVarContainer",
    "fields": [
        {"name": "tag", "type": "uint16"},
        {"name": "blob", "type": {"kind": "byte_list", "limit": 64}},
        {"name": "flag", "type": "bool"},
        {"name": "nums", "type": {"kind": "list", "element": "uint32", "limit": 16}},
        {"name": "bits", "type": {"kind": "bitlist", "limit": 32}},
    ],
}
SCHEMA_UNION_HOLDER = {
    "kind": "container",
    "name": "UnionHolder",
    "fields": [
        {"name": "id", "type": "uint64"},
        {
            "name": "payload",
            "type": {
                "kind": "union",
                "variants": [
                    None,
                    "uint32",
                    {"kind": "byte_list", "limit": 32},
                    SCHEMA_CHECKPOINT,
                ],
            },
        },
    ],
}
SCHEMA_NESTED_STATE = {
    "kind": "container",
    "name": "NestedState",
    "fields": [
        {"name": "slot", "type": "uint64"},
        {"name": "fork", "type": SCHEMA_FORK},
        {"name": "validators", "type": {"kind": "list", "element": SCHEMA_VALIDATOR, "limit": 16}},
        {"name": "withdrawals", "type": {"kind": "list", "element": SCHEMA_WITHDRAWAL, "limit": 16}},
        {"name": "extra", "type": {"kind": "byte_list", "limit": 64}},
    ],
}


def hex_b(b: bytes) -> str:
    return "0x" + b.hex()


def make_valid_cases() -> list[tuple[str, Any, Any, Any]]:
    """Returns (name, schema_json_obj, value_json_obj, remerkleable_instance)."""
    cases: list[tuple[str, Any, Any, Any]] = []

    # 1-14: Basic types
    cases.append(("bool_false", "bool", False, boolean(False)))
    cases.append(("bool_true", "bool", True, boolean(True)))
    cases.append(("uint8_0", "uint8", 0, uint8(0)))
    cases.append(("uint8_255", "uint8", 255, uint8(255)))
    cases.append(("uint16_0x1234", "uint16", 0x1234, uint16(0x1234)))
    cases.append(("uint16_max", "uint16", 65535, uint16(65535)))
    cases.append(("uint32_deadbeef", "uint32", 0xDEADBEEF, uint32(0xDEADBEEF)))
    cases.append(("uint32_max", "uint32", 0xFFFFFFFF, uint32(0xFFFFFFFF)))
    cases.append(("uint64_0", "uint64", "0", uint64(0)))
    cases.append(("uint64_pattern", "uint64", str(0x0102030405060708), uint64(0x0102030405060708)))
    cases.append(("uint64_max", "uint64", str((1 << 64) - 1), uint64((1 << 64) - 1)))
    cases.append(("uint128_large", "uint128", str((1 << 100) + 123456789), uint128((1 << 100) + 123456789)))
    cases.append(("uint128_max", "uint128", str((1 << 128) - 1), uint128((1 << 128) - 1)))
    cases.append(("uint256_max", "uint256", str((1 << 256) - 1), uint256((1 << 256) - 1)))
    cases.append(("uint256_2_128", "uint256", str(1 << 128), uint256(1 << 128)))

    # 16-22: ByteVector and ByteList
    for n in (1, 4, 20, 32, 48, 96):
        raw = bytes((i * 13 + 7) & 0xFF for i in range(n))
        cases.append(
            (
                f"byte_vector_{n}",
                {"kind": "byte_vector", "length": n},
                hex_b(raw),
                ByteVector[n](raw),
            )
        )
    cases.append(("byte_list_empty", {"kind": "byte_list", "limit": 64}, "0x", ByteList[64](b"")))
    raw40 = bytes(range(40))
    cases.append(
        ("byte_list_40", {"kind": "byte_list", "limit": 64}, hex_b(raw40), ByteList[64](raw40))
    )
    cases.append(
        (
            "byte_list_sparse_limit",
            {"kind": "byte_list", "limit": str(1 << 32)},
            "0xdeadbeef",
            ByteList[1 << 32](b"\xde\xad\xbe\xef"),
        )
    )

    # 25-34: Bitvector and Bitlist
    for n in (1, 7, 8, 9, 32, 256, 257):
        bits = [(i % 3 == 0) for i in range(n)]
        cases.append(
            (
                f"bitvector_{n}",
                {"kind": "bitvector", "length": n},
                bits,
                Bitvector[n](*bits),
            )
        )
    for lim, blen in ((16, 0), (16, 1), (16, 5), (16, 8), (16, 9), (512, 255), (512, 256), (512, 257)):
        bits = [(i % 2 == 0) for i in range(blen)]
        cases.append(
            (
                f"bitlist_{lim}_len_{blen}",
                {"kind": "bitlist", "limit": lim},
                bits,
                Bitlist[lim](*bits),
            )
        )

    # 40-50: Vector and List (basic, composite, variable, sparse 2^40!)
    cases.append(
        (
            "vector_uint16_5",
            {"kind": "vector", "element": "uint16", "length": 5},
            [1, 2, 300, 4000, 65535],
            SszVector[uint16, 5](1, 2, 300, 4000, 65535),
        )
    )
    cases.append(
        (
            "vector_uint64_5",
            {"kind": "vector", "element": "uint64", "length": 5},
            ["10", "20", "30", "40", "50"],
            SszVector[uint64, 5](10, 20, 30, 40, 50),
        )
    )
    cases.append(
        (
            "vector_var_bytelist_3",
            {"kind": "vector", "element": {"kind": "byte_list", "limit": 16}, "length": 3},
            ["0x", "0xaa", "0xbbccdd"],
            SszVector[ByteList[16], 3](ByteList[16](b""), ByteList[16](b"\xaa"), ByteList[16](b"\xbb\xcc\xdd")),
        )
    )
    cases.append(
        (
            "list_uint64_empty",
            {"kind": "list", "element": "uint64", "limit": 16},
            [],
            SszList[uint64, 16](),
        )
    )
    cases.append(
        (
            "list_uint64_5",
            {"kind": "list", "element": "uint64", "limit": 16},
            ["1", "2", "3", "4", "5"],
            SszList[uint64, 16](1, 2, 3, 4, 5),
        )
    )
    cases.append(
        (
            "list_var_bytelist",
            {"kind": "list", "element": {"kind": "byte_list", "limit": 16}, "limit": 8},
            ["0x01", "0x", "0x020304"],
            SszList[ByteList[16], 8](ByteList[16](b"\x01"), ByteList[16](b""), ByteList[16](b"\x02\x03\x04")),
        )
    )
    # SPARSE 2^40 LISTS!
    limit_2_40 = 1 << 40
    cases.append(
        (
            "sparse_list_uint64_2_40_empty",
            {"kind": "list", "element": "uint64", "limit": str(limit_2_40)},
            [],
            SszList[uint64, limit_2_40](),
        )
    )
    cases.append(
        (
            "sparse_list_uint64_2_40_four",
            {"kind": "list", "element": "uint64", "limit": str(limit_2_40)},
            ["100", "200", "300", "400"],
            SszList[uint64, limit_2_40](100, 200, 300, 400),
        )
    )
    b32_a = bytes([0x11] * 32)
    b32_b = bytes([0x22] * 32)
    cases.append(
        (
            "sparse_list_bytes32_2_40",
            {"kind": "list", "element": "bytes32", "limit": str(limit_2_40)},
            [hex_b(b32_a), hex_b(b32_b)],
            SszList[Bytes32, limit_2_40](Bytes32(b32_a), Bytes32(b32_b)),
        )
    )

    # 51-55: Union variants
    u_type = SszUnion[None, uint32, ByteList[32], Checkpoint]
    u_schema = SCHEMA_UNION_HOLDER["fields"][1]["type"]
    cases.append(("union_none", u_schema, {"selector": 0, "value": None}, u_type(selector=0, value=None)))
    cases.append(("union_uint32", u_schema, {"selector": 1, "value": 98765}, u_type(selector=1, value=uint32(98765))))
    cases.append(
        (
            "union_bytelist",
            u_schema,
            {"selector": 2, "value": "0xcafebabe"},
            u_type(selector=2, value=ByteList[32](b"\xca\xfe\xba\xbe")),
        )
    )
    cases.append(
        (
            "union_container_checkpoint",
            u_schema,
            {"selector": 3, "value": {"epoch": "42", "root": hex_b(b32_a)}},
            u_type(selector=3, value=Checkpoint(epoch=42, root=b32_a)),
        )
    )

    # 55-68: Full Ethereum Consensus Containers
    cases.append(
        (
            "eth_checkpoint",
            SCHEMA_CHECKPOINT,
            {"epoch": "320000", "root": hex_b(b32_a)},
            Checkpoint(epoch=320000, root=b32_a),
        )
    )
    cases.append(
        (
            "eth_fork",
            SCHEMA_FORK,
            {"previous_version": "0x03000000", "current_version": "0x04000000", "epoch": "269568"},
            Fork(previous_version=b"\x03\x00\x00\x00", current_version=b"\x04\x00\x00\x00", epoch=269568),
        )
    )
    cases.append(
        (
            "eth_eth1_data",
            SCHEMA_ETH1DATA,
            {"deposit_root": hex_b(b32_a), "deposit_count": "1500000", "block_hash": hex_b(b32_b)},
            Eth1Data(deposit_root=b32_a, deposit_count=1500000, block_hash=b32_b),
        )
    )
    hdr_val = {
        "slot": "10240000",
        "proposer_index": "512",
        "parent_root": hex_b(b32_a),
        "state_root": hex_b(b32_b),
        "body_root": hex_b(bytes([0x33] * 32)),
    }
    hdr_obj = BeaconBlockHeader(
        slot=10240000,
        proposer_index=512,
        parent_root=b32_a,
        state_root=b32_b,
        body_root=bytes([0x33] * 32),
    )
    cases.append(("eth_beacon_block_header", SCHEMA_HEADER, hdr_val, hdr_obj))
    cases.append(
        (
            "eth_attestation_data",
            SCHEMA_ATTESTATION_DATA,
            {
                "slot": "10240001",
                "index": "7",
                "beacon_block_root": hex_b(b32_a),
                "source": {"epoch": "319999", "root": hex_b(b32_a)},
                "target": {"epoch": "320000", "root": hex_b(b32_b)},
            },
            AttestationData(
                slot=10240001,
                index=7,
                beacon_block_root=b32_a,
                source=Checkpoint(epoch=319999, root=b32_a),
                target=Checkpoint(epoch=320000, root=b32_b),
            ),
        )
    )
    addr20 = bytes(range(1, 21))
    cases.append(
        (
            "eth_withdrawal",
            SCHEMA_WITHDRAWAL,
            {"index": "99", "validator_index": "1234", "address": hex_b(addr20), "amount": "32000000000"},
            Withdrawal(index=99, validator_index=1234, address=addr20, amount=32000000000),
        )
    )
    pk48 = bytes(range(48))
    sig96 = bytes(range(96))
    cases.append(
        (
            "eth_deposit_data",
            SCHEMA_DEPOSIT_DATA,
            {
                "pubkey": hex_b(pk48),
                "withdrawal_credentials": hex_b(b32_a),
                "amount": "32000000000",
                "signature": hex_b(sig96),
            },
            DepositData(pubkey=pk48, withdrawal_credentials=b32_a, amount=32000000000, signature=sig96),
        )
    )
    sc_bits = [(i % 5 != 0) for i in range(512)]
    cases.append(
        (
            "eth_sync_aggregate",
            SCHEMA_SYNC_AGGREGATE,
            {"sync_committee_bits": sc_bits, "sync_committee_signature": hex_b(sig96)},
            SyncAggregate(sync_committee_bits=Bitvector[512](*sc_bits), sync_committee_signature=sig96),
        )
    )
    cases.append(
        (
            "eth_signed_beacon_block_header",
            SCHEMA_SIGNED_HEADER,
            {"message": hdr_val, "signature": hex_b(sig96)},
            SignedBeaconBlockHeader(message=hdr_obj, signature=sig96),
        )
    )
    val_j = {
        "pubkey": hex_b(pk48),
        "withdrawal_credentials": hex_b(b32_a),
        "effective_balance": "32000000000",
        "slashed": False,
        "activation_eligibility_epoch": "0",
        "activation_epoch": "0",
        "exit_epoch": str((1 << 64) - 1),
        "withdrawable_epoch": str((1 << 64) - 1),
    }
    val_obj = Validator(
        pubkey=pk48,
        withdrawal_credentials=b32_a,
        effective_balance=32000000000,
        slashed=False,
        activation_eligibility_epoch=0,
        activation_epoch=0,
        exit_epoch=(1 << 64) - 1,
        withdrawable_epoch=(1 << 64) - 1,
    )
    cases.append(("eth_validator", SCHEMA_VALIDATOR, val_j, val_obj))
    bloom = bytes((i * 3) & 0xFF for i in range(256))
    cases.append(
        (
            "eth_execution_payload_header",
            SCHEMA_EXEC_HEADER,
            {
                "parent_hash": hex_b(b32_a),
                "fee_recipient": hex_b(addr20),
                "state_root": hex_b(b32_b),
                "receipts_root": hex_b(b32_a),
                "logs_bloom": hex_b(bloom),
                "prev_randao": hex_b(b32_b),
                "block_number": "21000000",
                "gas_limit": "30000000",
                "gas_used": "15432100",
                "timestamp": "1733720000",
                "extra_data": "0x6d6f6f6e2d73737a",
                "base_fee_per_gas": "25000000000",
                "block_hash": hex_b(bytes([0x99] * 32)),
                "transactions_root": hex_b(b32_a),
                "withdrawals_root": hex_b(b32_b),
            },
            ExecutionPayloadHeader(
                parent_hash=b32_a,
                fee_recipient=addr20,
                state_root=b32_b,
                receipts_root=b32_a,
                logs_bloom=bloom,
                prev_randao=b32_b,
                block_number=21000000,
                gas_limit=30000000,
                gas_used=15432100,
                timestamp=1733720000,
                extra_data=b"moon-ssz",
                base_fee_per_gas=25000000000,
                block_hash=bytes([0x99] * 32),
                transactions_root=b32_a,
                withdrawals_root=b32_b,
            ),
        )
    )
    cases.append(
        (
            "mixed_var_container",
            SCHEMA_MIXED_VAR,
            {
                "tag": 42,
                "blob": "0x0102030405",
                "flag": True,
                "nums": [10, 20, 30],
                "bits": [True, False, True, True, False, False, True],
            },
            MixedVarContainer(
                tag=42,
                blob=b"\x01\x02\x03\x04\x05",
                flag=True,
                nums=SszList[uint32, 16](10, 20, 30),
                bits=Bitlist[32](True, False, True, True, False, False, True),
            ),
        )
    )
    cases.append(
        (
            "union_holder_container",
            SCHEMA_UNION_HOLDER,
            {"id": "777", "payload": {"selector": 3, "value": {"epoch": "88", "root": hex_b(b32_b)}}},
            UnionHolder(
                id=777,
                payload=u_type(selector=3, value=Checkpoint(epoch=88, root=b32_b)),
            ),
        )
    )
    cases.append(
        (
            "nested_beacon_state_lite",
            SCHEMA_NESTED_STATE,
            {
                "slot": "500000",
                "fork": {"previous_version": "0x01000000", "current_version": "0x02000000", "epoch": "100"},
                "validators": [val_j],
                "withdrawals": [
                    {"index": "1", "validator_index": "0", "address": hex_b(addr20), "amount": "1000"},
                    {"index": "2", "validator_index": "0", "address": hex_b(addr20), "amount": "2000"},
                ],
                "extra": "0xabcdef",
            },
            NestedState(
                slot=500000,
                fork=Fork(previous_version=b"\x01\x00\x00\x00", current_version=b"\x02\x00\x00\x00", epoch=100),
                validators=SszList[Validator, 16](val_obj),
                withdrawals=SszList[Withdrawal, 16](
                    Withdrawal(index=1, validator_index=0, address=addr20, amount=1000),
                    Withdrawal(index=2, validator_index=0, address=addr20, amount=2000),
                ),
                extra=b"\xab\xcd\xef",
            ),
        )
    )
    # Red-team boundary differential cases (limit=0 lists, chunk neighbors 31/33, 128-option Union)
    cases.append(
        (
            "list_uint64_limit_0",
            {"kind": "list", "element": "uint64", "limit": 0},
            [],
            SszList[uint64, 0](),
        )
    )
    cases.append(
        (
            "byte_list_limit_0",
            {"kind": "byte_list", "limit": 0},
            "0x",
            ByteList[0](b""),
        )
    )
    cases.append(
        (
            "bitlist_limit_0",
            {"kind": "bitlist", "limit": 0},
            [],
            Bitlist[0](),
        )
    )
    for n in (31, 33):
        raw_n = bytes((i * 19 + 5) & 0xFF for i in range(n))
        cases.append(
            (
                f"byte_vector_chunk_neighbor_{n}",
                {"kind": "byte_vector", "length": n},
                hex_b(raw_n),
                ByteVector[n](raw_n),
            )
        )
    u128_cls = SszUnion[tuple([uint8] * 128)]
    cases.append(
        (
            "union_128_max_selector_127",
            {"kind": "union", "variants": ["uint8"] * 128},
            {"selector": 127, "value": 42},
            u128_cls(selector=127, value=uint8(42)),
        )
    )
    return cases


def make_invalid_cases() -> list[tuple[str, Any, Any, bytes, bool]]:
    """Returns (name, schema_json_obj, remerkleable_cls, malformed_ssz_bytes, expect_remerkleable_reject).
    Note: remerkleable.deserialize has 2 known permissive quirks (bool 0x02 and Union[None] trailing bytes)
    where Ethereum's SSZ spec requires strict rejection; moon-ssz enforces the strict spec on all 12 cases.
    """
    return [
        ("invalid_bool_0x02", "bool", boolean, b"\x02", False),
        ("invalid_bool_trailing", "bool", boolean, b"\x01\x00", True),
        ("invalid_uint32_truncated", "uint32", uint32, b"\x01\x02\x03", True),
        ("invalid_uint32_trailing", "uint32", uint32, b"\x01\x02\x03\x04\x05", True),
        ("invalid_bitvector_unused_high_bit", {"kind": "bitvector", "length": 10}, Bitvector[10], b"\x00\x04", True),
        ("invalid_bitlist_empty", {"kind": "bitlist", "limit": 16}, Bitlist[16], b"", True),
        ("invalid_bitlist_trailing_zero", {"kind": "bitlist", "limit": 16}, Bitlist[16], b"\x05\x00", True),
        ("invalid_bitlist_over_limit", {"kind": "bitlist", "limit": 4}, Bitlist[4], b"\x20", True),
        (
            "invalid_container_non_monotonic_offsets",
            {
                "kind": "container",
                "name": "Two",
                "fields": [
                    {"name": "a", "type": {"kind": "byte_list", "limit": 16}},
                    {"name": "b", "type": {"kind": "byte_list", "limit": 16}},
                ],
            },
            type("Two", (Container,), {"__annotations__": {"a": ByteList[16], "b": ByteList[16]}}),
            b"\x08\x00\x00\x00\x06\x00\x00\x00\xaa\xbb",
            True,
        ),
        (
            "invalid_union_oob_selector",
            {"kind": "union", "variants": [None, "uint16"]},
            SszUnion[None, uint16],
            b"\x02\x00\x00",
            True,
        ),
        (
            "invalid_union_none_trailing",
            {"kind": "union", "variants": [None, "uint16"]},
            SszUnion[None, uint16],
            b"\x00\x01",
            False,
        ),
        (
            "invalid_var_list_bad_first_offset",
            {"kind": "list", "element": {"kind": "byte_list", "limit": 16}, "limit": 8},
            SszList[ByteList[16], 8],
            b"\x05\x00\x00\x00\xaa",
            True,
        ),
    ]


def main() -> int:
    global CLI_CMD
    CLI_CMD = build_native_cli()

    valid_cases = make_valid_cases()
    invalid_cases = make_invalid_cases()
    results: list[dict[str, Any]] = []
    failures: list[str] = []

    # 1. Valid encode / decode / HashTreeRoot differential cases
    for name, schema_obj, val_obj, ref_obj in valid_cases:
        schema_s = json.dumps(schema_obj, separators=(",", ":"))
        val_s = json.dumps(val_obj, separators=(",", ":"))
        ref_ssz = hex_b(bytes(ref_obj.encode_bytes()))
        ref_root = hex_b(bytes(ref_obj.hash_tree_root()))

        enc_res = run_cli("encode", schema_s, val_s)
        htr_res = run_cli("hash-tree-root", schema_s, val_s)
        dec_res = run_cli("decode", schema_s, ref_ssz)

        ok = (
            enc_res.get("ok") is True
            and htr_res.get("ok") is True
            and dec_res.get("ok") is True
            and enc_res.get("ssz_hex") == ref_ssz
            and htr_res.get("root") == ref_root
        )
        # Re-encode decoded value to confirm canonical round-trip!
        if ok:
            re_enc = run_cli("encode", schema_s, json.dumps(dec_res["value"], separators=(",", ":")))
            if re_enc.get("ssz_hex") != ref_ssz:
                ok = False
        if not ok:
            failures.append(
                f"VALID FAIL [{name}]: ref_ssz={ref_ssz} got={enc_res} | ref_root={ref_root} got={htr_res}"
            )
        results.append(
            {
                "case": name,
                "category": "valid_codec_htr",
                "passed": ok,
                "ssz_bytes": len(ref_obj.encode_bytes()),
                "hash_tree_root": ref_root,
            }
        )

    # 2. Proof differential cases (Single-Proof & Multi-Proof verified against remerkleable root!)
    by_name = {c[0]: c for c in valid_cases}
    proof_targets = [
        ("proof_header_state_root", SCHEMA_HEADER, by_name["eth_beacon_block_header"][2], by_name["eth_beacon_block_header"][3], ["state_root"]),
        ("proof_header_multi", SCHEMA_HEADER, by_name["eth_beacon_block_header"][2], by_name["eth_beacon_block_header"][3], ["slot", "state_root", "body_root"]),
        ("proof_exec_header_multi", SCHEMA_EXEC_HEADER, by_name["eth_execution_payload_header"][2], by_name["eth_execution_payload_header"][3], ["block_number", "base_fee_per_gas", "block_hash", "extra_data.__length__"]),
        ("proof_nested_state_multi", SCHEMA_NESTED_STATE, by_name["nested_beacon_state_lite"][2], by_name["nested_beacon_state_lite"][3], ["slot", "fork.epoch", "validators.__length__", "validators[0].effective_balance", "withdrawals[1].amount"]),
        ("proof_sparse_2_40_list", {"kind": "list", "element": "uint64", "limit": str(1 << 40)}, ["100", "200", "300", "400"], SszList[uint64, 1 << 40](100, 200, 300, 400), ["[0]", "__length__"]),
        ("proof_union_holder", SCHEMA_UNION_HOLDER, by_name["union_holder_container"][2], by_name["union_holder_container"][3], ["id", "payload.__selector__", "payload[3].epoch"]),
    ]
    for pname, schema_obj, val_obj, ref_obj, paths in proof_targets:
        schema_s = json.dumps(schema_obj, separators=(",", ":"))
        val_s = json.dumps(val_obj, separators=(",", ":"))
        ref_root_bytes = bytes(ref_obj.hash_tree_root())

        # Compile each path via moon-ssz CLI
        gindices: list[int] = []
        for p in paths:
            gres = run_cli("gindex", schema_s, p)
            assert gres.get("ok") is True, f"gindex failed for {pname}/{p}: {gres}"
            gindices.append(int(gres["gindex"]))

        if len(gindices) == 1:
            pres = run_cli("prove", schema_s, val_s, str(gindices[0]))
            assert pres.get("ok") is True, f"prove failed: {pres}"
            leaf = bytes.fromhex(pres["proof"]["leaf"][2:])
            branch = [bytes.fromhex(x[2:]) for x in pres["proof"]["branch"]]
            py_root = py_calculate_merkle_root(leaf, branch, gindices[0])
            ok = py_root == ref_root_bytes and pres["root"] == hex_b(ref_root_bytes)
        else:
            mpres = run_cli("multiproof", schema_s, val_s, json.dumps(gindices))
            assert mpres.get("ok") is True, f"multiproof failed: {mpres}"
            leaves = [bytes.fromhex(x[2:]) for x in mpres["proof"]["leaves"]]
            helpers = [bytes.fromhex(x[2:]) for x in mpres["proof"]["helpers"]]
            py_root = py_calculate_multi_merkle_root(leaves, helpers, gindices)
            ok = py_root == ref_root_bytes and mpres["root"] == hex_b(ref_root_bytes)

        if not ok:
            failures.append(f"PROOF FAIL [{pname}]: computed root != remerkleable root")
        results.append(
            {
                "case": pname,
                "category": "proof_interop",
                "passed": ok,
                "paths": paths,
                "gindices": [str(g) for g in gindices],
                "hash_tree_root": hex_b(ref_root_bytes),
            }
        )

    # 3. Malformed SSZ rejection differential checks
    for iname, schema_obj, ref_cls, bad_bytes, expect_ref_reject in invalid_cases:
        schema_s = json.dumps(schema_obj, separators=(",", ":"))
        ref_rejected = False
        try:
            ref_cls.deserialize(io.BytesIO(bad_bytes), len(bad_bytes))
        except Exception:
            ref_rejected = True
        dec_res = run_cli("decode", schema_s, hex_b(bad_bytes))
        moon_rejected = dec_res.get("ok") is False
        ok = moon_rejected and (ref_rejected or not expect_ref_reject)
        if not ok:
            failures.append(
                f"INVALID FAIL [{iname}]: ref_rejected={ref_rejected}, moon_rejected={moon_rejected} ({dec_res})"
            )
        results.append(
            {
                "case": iname,
                "category": "invalid_rejection",
                "passed": ok,
                "remerkleable_rejected": ref_rejected,
                "moon_ssz_rejected": moon_rejected,
                "moon_ssz_stricter_than_remerkleable": moon_rejected and not ref_rejected,
                "moon_ssz_error_kind": dec_res.get("error", {}).get("kind", ""),
            }
        )

    # 4. Zero-full-decode slice & variable-delta patch differential checks vs remerkleable
    slice_cases = [
        ("slice_header_slot", SCHEMA_HEADER, by_name["eth_beacon_block_header"][3], "slot", str(int(by_name["eth_beacon_block_header"][3].slot))),
        ("slice_header_state_root", SCHEMA_HEADER, by_name["eth_beacon_block_header"][3], "state_root", hex_b(bytes(by_name["eth_beacon_block_header"][3].state_root))),
        ("slice_exec_extra_data", SCHEMA_EXEC_HEADER, by_name["eth_execution_payload_header"][3], "extra_data", hex_b(bytes(by_name["eth_execution_payload_header"][3].extra_data))),
        ("slice_exec_block_number", SCHEMA_EXEC_HEADER, by_name["eth_execution_payload_header"][3], "block_number", str(int(by_name["eth_execution_payload_header"][3].block_number))),
        ("slice_nested_validator0_bal", SCHEMA_NESTED_STATE, by_name["nested_beacon_state_lite"][3], "validators[0].effective_balance", str(int(by_name["nested_beacon_state_lite"][3].validators[0].effective_balance))),
        ("slice_nested_withdrawal1_amt", SCHEMA_NESTED_STATE, by_name["nested_beacon_state_lite"][3], "withdrawals[1].amount", str(int(by_name["nested_beacon_state_lite"][3].withdrawals[1].amount))),
        ("slice_nested_fork_cur", SCHEMA_NESTED_STATE, by_name["nested_beacon_state_lite"][3], "fork.current_version", hex_b(bytes(by_name["nested_beacon_state_lite"][3].fork.current_version))),
        ("slice_union_active_epoch", SCHEMA_UNION_HOLDER, by_name["union_holder_container"][3], "payload[3].epoch", str(int(by_name["union_holder_container"][3].payload.value().epoch))),
    ]
    for sname, schema_obj, ref_obj, path_str, expected_val in slice_cases:
        schema_s = json.dumps(schema_obj, separators=(",", ":"))
        raw_hex = hex_b(ref_obj.encode_bytes())
        sres = run_cli("slice", schema_s, raw_hex, path_str)
        ok = sres.get("ok") is True and sres.get("value") == expected_val
        if not ok:
            failures.append(f"SLICE FAIL [{sname}]: expected={expected_val} got={sres}")
        results.append({"case": sname, "category": "slice_and_patch_interop", "passed": ok, "path": path_str})

    def clone_and_mutate_header():
        obj = BeaconBlockHeader(
            slot=987654,
            proposer_index=by_name["eth_beacon_block_header"][3].proposer_index,
            parent_root=by_name["eth_beacon_block_header"][3].parent_root,
            state_root=by_name["eth_beacon_block_header"][3].state_root,
            body_root=by_name["eth_beacon_block_header"][3].body_root,
        )
        return obj

    hdr_mut = clone_and_mutate_header()
    exec_orig = by_name["eth_execution_payload_header"][3]
    exec_cls = type(exec_orig)
    exec_grow = exec_cls.deserialize(io.BytesIO(exec_orig.encode_bytes()), len(exec_orig.encode_bytes()))
    exec_grow.extra_data = ByteList[32](b"\xde\xad\xbe\xef\x01\x02\x03\x04\x05\x06\x07\x08\x09")
    exec_shrink = exec_cls.deserialize(io.BytesIO(exec_orig.encode_bytes()), len(exec_orig.encode_bytes()))
    exec_shrink.extra_data = ByteList[32](b"")
    exec_fee = exec_cls.deserialize(io.BytesIO(exec_orig.encode_bytes()), len(exec_orig.encode_bytes()))
    exec_fee.base_fee_per_gas = uint256(123456789012345678901234567890)

    nested_orig = by_name["nested_beacon_state_lite"][3]
    nested_cls = type(nested_orig)
    nested_bal = nested_cls.deserialize(io.BytesIO(nested_orig.encode_bytes()), len(nested_orig.encode_bytes()))
    nested_bal.validators[0].effective_balance = uint64(31999999999)
    nested_fork = nested_cls.deserialize(io.BytesIO(nested_orig.encode_bytes()), len(nested_orig.encode_bytes()))
    nested_fork.fork.current_version = Bytes4(b"\x99\x88\x77\x66")

    var_list_cls = SszList[ByteList[32], 16]
    var_list_orig = var_list_cls(ByteList[32](b"\x01\x02"), ByteList[32](b"\x03\x04\x05"), ByteList[32](b"\x06"))
    var_list_grow = var_list_cls(ByteList[32](b"\xaa\xbb\xcc\xdd\xee\xff"), ByteList[32](b"\x03\x04\x05"), ByteList[32](b"\x06"))
    var_list_shrink = var_list_cls(ByteList[32](b"\x01\x02"), ByteList[32](b""), ByteList[32](b"\x06"))
    SCHEMA_VAR_LIST = {"kind": "list", "element": {"kind": "byte_list", "limit": "32"}, "limit": "16"}

    var_vec_cls = SszVector[ByteList[32], 3]
    var_vec_orig = var_vec_cls(ByteList[32](b"\x10"), ByteList[32](b"\x20\x21\x22"), ByteList[32](b"\x30\x31"))
    var_vec_mid = var_vec_cls(ByteList[32](b"\x10"), ByteList[32](b"\xaa\xbb\xcc\xdd\xee"), ByteList[32](b"\x30\x31"))
    SCHEMA_VAR_VEC = {"kind": "vector", "element": {"kind": "byte_list", "limit": "32"}, "length": 3}

    bv_orig = Bitvector[10](1, 0, 0, 1, 0, 0, 0, 0, 1, 0)
    bv_mut = Bitvector[10](1, 1, 0, 1, 0, 0, 0, 0, 1, 0)
    bl_orig = Bitlist[32](0, 1, 0, 1, 1)
    bl_mut = Bitlist[32](0, 1, 0, 1, 0)

    patch_cases = [
        ("patch_header_slot", SCHEMA_HEADER, by_name["eth_beacon_block_header"][3], "slot", '"987654"', hdr_mut),
        ("patch_exec_extra_grow", SCHEMA_EXEC_HEADER, exec_orig, "extra_data", '"0xdeadbeef010203040506070809"', exec_grow),
        ("patch_exec_extra_empty", SCHEMA_EXEC_HEADER, exec_orig, "extra_data", '"0x"', exec_shrink),
        ("patch_exec_uint256_fee", SCHEMA_EXEC_HEADER, exec_orig, "base_fee_per_gas", '"123456789012345678901234567890"', exec_fee),
        ("patch_nested_validator_bal", SCHEMA_NESTED_STATE, nested_orig, "validators[0].effective_balance", '"31999999999"', nested_bal),
        ("patch_nested_fork_bytes4", SCHEMA_NESTED_STATE, nested_orig, "fork.current_version", '"0x99887766"', nested_fork),
        ("patch_var_list_elem0_grow", SCHEMA_VAR_LIST, var_list_orig, "[0]", '"0xaabbccddeeff"', var_list_grow),
        ("patch_var_list_elem1_empty", SCHEMA_VAR_LIST, var_list_orig, "[1]", '"0x"', var_list_shrink),
        ("patch_var_vec_mid_grow", SCHEMA_VAR_VEC, var_vec_orig, "[1]", '"0xaabbccddee"', var_vec_mid),
        ("patch_bitvector_bit1", {"kind": "bitvector", "length": 10}, bv_orig, "[1]", "true", bv_mut),
        ("patch_bitlist_bit4", {"kind": "bitlist", "limit": "32"}, bl_orig, "[4]", "false", bl_mut),
    ]
    for pname, schema_obj, orig_obj, path_str, new_val_s, ref_after in patch_cases:
        schema_s = json.dumps(schema_obj, separators=(",", ":"))
        pres = run_cli("patch", schema_s, hex_b(orig_obj.encode_bytes()), path_str, new_val_s)
        expected_hex = hex_b(ref_after.encode_bytes())
        ok = pres.get("ok") is True and pres.get("ssz_hex") == expected_hex
        if not ok:
            failures.append(f"PATCH FAIL [{pname}]: expected={expected_hex} got={pres}")
        results.append({"case": pname, "category": "slice_and_patch_interop", "passed": ok, "path": path_str})

    # 5. Independent Python EIP-7495 StableContainer & EIP-7916 ProgressiveList / ProgressiveBitlist Spec Oracle
    ZERO_HASHES = [b"\x00" * 32]
    for _ in range(64):
        ZERO_HASHES.append(sha256_pair_py(ZERO_HASHES[-1], ZERO_HASHES[-1]))

    def py_merkleize_chunks(chunks: list[bytes], limit: int) -> bytes:
        depth = 0 if limit <= 1 else (limit - 1).bit_length()
        if not chunks:
            return ZERO_HASHES[depth]
        layer = list(chunks)
        for d in range(depth):
            if len(layer) % 2 == 1:
                layer.append(ZERO_HASHES[d])
            layer = [sha256_pair_py(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        return layer[0]

    def py_merkleize_progressive(chunks: list[bytes], num_leaves: int = 1) -> bytes:
        if len(chunks) == 0:
            return ZERO_HASHES[0]
        left = py_merkleize_chunks(chunks[:num_leaves], num_leaves)
        right = py_merkleize_progressive(chunks[num_leaves:], num_leaves * 4)
        return sha256_pair_py(left, right)

    def py_mix_in_aux(root: bytes, aux: bytes) -> bytes:
        return sha256_pair_py(root, aux)

    def py_u64_chunk(n: int) -> bytes:
        return n.to_bytes(8, "little") + b"\x00" * 24

    def py_pack_u64s(vals: list[int]) -> list[bytes]:
        raw = b"".join(v.to_bytes(8, "little") for v in vals)
        out = []
        for i in range(0, len(raw), 32):
            blk = raw[i : i + 32]
            out.append(blk + b"\x00" * (32 - len(blk)))
        return out

    def py_pack_bits(bits: list[int]) -> list[bytes]:
        if not bits:
            return []
        raw = bytearray((len(bits) + 7) // 8)
        for idx, b in enumerate(bits):
            if b:
                raw[idx // 8] |= 1 << (idx % 8)
        out = []
        for i in range(0, len(raw), 32):
            blk = bytes(raw[i : i + 32])
            out.append(blk + b"\x00" * (32 - len(blk)))
        return out

    def py_encode_bitlist(bits: list[int]) -> bytes:
        n = len(bits)
        buf = bytearray(n // 8 + 1)
        for i, b in enumerate(bits):
            if b:
                buf[i // 8] |= 1 << (i % 8)
        buf[n // 8] |= 1 << (n % 8)
        return bytes(buf)

    # EIP-7916 ProgressiveList[uint64] across subtree boundaries (0, 1, 4, 5, 21, 22 chunks -> 0, 4, 16, 20, 84, 88 uint64s)
    SCHEMA_PROG_U64 = {"kind": "progressive_list", "element": "uint64"}
    for cnt in (0, 1, 4, 5, 17, 21, 85):
        vals = [i * 7 + 3 for i in range(cnt)]
        ref_bytes = b"".join(v.to_bytes(8, "little") for v in vals)
        ref_root = py_mix_in_aux(py_merkleize_progressive(py_pack_u64s(vals)), py_u64_chunk(cnt))
        schema_s = json.dumps(SCHEMA_PROG_U64, separators=(",", ":"))
        val_s = json.dumps([str(v) for v in vals], separators=(",", ":"))
        enc_r = run_cli("encode", schema_s, val_s)
        htr_r = run_cli("hash-tree-root", schema_s, val_s)
        dec_r = run_cli("decode", schema_s, hex_b(ref_bytes))
        ok = (
            enc_r.get("ok") is True
            and enc_r.get("ssz_hex") == hex_b(ref_bytes)
            and htr_r.get("ok") is True
            and htr_r.get("root") == hex_b(ref_root)
            and dec_r.get("ok") is True
            and dec_r.get("value") == [str(v) for v in vals]
        )
        cname = f"eip7916_prog_list_u64_{cnt}"
        if not ok:
            failures.append(f"EIP7916 LIST FAIL [{cname}]: enc={enc_r} htr={htr_r}")
        results.append({"case": cname, "category": "eip7495_eip7916_interop", "passed": ok})

    # EIP-7916 ProgressiveBitlist across 0, 1, 8, 256, 257, 1281 bits (tier 1 + tier 4 + tier 16)
    SCHEMA_PROG_BITS = {"kind": "progressive_bitlist"}
    for bcnt in (0, 1, 8, 256, 257, 1281):
        bits = [(i * 3 + 1) % 2 for i in range(bcnt)]
        ref_bytes = py_encode_bitlist(bits)
        ref_root = py_mix_in_aux(py_merkleize_progressive(py_pack_bits(bits)), py_u64_chunk(bcnt))
        schema_s = json.dumps(SCHEMA_PROG_BITS, separators=(",", ":"))
        val_s = json.dumps([bool(b) for b in bits], separators=(",", ":"))
        enc_r = run_cli("encode", schema_s, val_s)
        htr_r = run_cli("hash-tree-root", schema_s, val_s)
        dec_r = run_cli("decode", schema_s, hex_b(ref_bytes))
        ok = (
            enc_r.get("ok") is True
            and enc_r.get("ssz_hex") == hex_b(ref_bytes)
            and htr_r.get("ok") is True
            and htr_r.get("root") == hex_b(ref_root)
            and dec_r.get("ok") is True
            and dec_r.get("value") == [bool(b) for b in bits]
        )
        cname = f"eip7916_prog_bitlist_{bcnt}"
        if not ok:
            failures.append(f"EIP7916 BITLIST FAIL [{cname}]: enc={enc_r} htr={htr_r}")
        results.append({"case": cname, "category": "eip7495_eip7916_interop", "passed": ok})

    # EIP-7495 StableContainer[8] differential tests (all inactive, subset active, all active + invalid active bit)
    SCHEMA_STABLE = {
        "kind": "stable_container",
        "name": "StableProfile",
        "max_fields": 8,
        "fields": [
            {"name": "nonce", "type": "uint64"},
            {"name": "tag", "type": {"kind": "byte_list", "limit": "32"}},
            {"name": "active", "type": "bool"},
        ],
    }
    stable_vectors = [
        ("eip7495_stable_none_active", {"nonce": None, "tag": None, "active": None}, [0] * 8, b"", [ZERO_HASHES[0]] * 3),
        (
            "eip7495_stable_partial_active",
            {"nonce": "42", "tag": None, "active": True},
            [1, 0, 1, 0, 0, 0, 0, 0],
            (42).to_bytes(8, "little") + b"\x01",
            [py_u64_chunk(42), ZERO_HASHES[0], b"\x01" + b"\x00" * 31],
        ),
        (
            "eip7495_stable_all_active",
            {"nonce": "99", "tag": "0xcafe", "active": False},
            [1, 1, 1, 0, 0, 0, 0, 0],
            (99).to_bytes(8, "little") + (13).to_bytes(4, "little") + b"\x00" + b"\xca\xfe",
            [
                py_u64_chunk(99),
                py_mix_in_aux(b"\xca\xfe" + b"\x00" * 30, py_u64_chunk(2)),
                b"\x00" * 32,
            ],
        ),
    ]
    schema_stable_s = json.dumps(SCHEMA_STABLE, separators=(",", ":"))
    for sname, val_obj, abits, body_bytes, field_roots in stable_vectors:
        bv_byte = sum((b << i) for i, b in enumerate(abits)).to_bytes(1, "little")
        ref_bytes = bv_byte + body_bytes
        aux_chunk = bv_byte + b"\x00" * 31
        ref_root = py_mix_in_aux(py_merkleize_chunks(field_roots, 8), aux_chunk)
        val_s = json.dumps(val_obj, separators=(",", ":"))
        enc_r = run_cli("encode", schema_stable_s, val_s)
        htr_r = run_cli("hash-tree-root", schema_stable_s, val_s)
        dec_r = run_cli("decode", schema_stable_s, hex_b(ref_bytes))
        ok = (
            enc_r.get("ok") is True
            and enc_r.get("ssz_hex") == hex_b(ref_bytes)
            and htr_r.get("ok") is True
            and htr_r.get("root") == hex_b(ref_root)
            and dec_r.get("ok") is True
        )
        if not ok:
            failures.append(f"EIP7495 FAIL [{sname}]: enc={enc_r} htr={htr_r}")
        results.append({"case": sname, "category": "eip7495_eip7916_interop", "passed": ok})

    # Malformed StableContainer with undeclared active bit 5 set (0x20) must be rejected
    bad_stable = run_cli("decode", schema_stable_s, "0x20")
    ok_bad_stable = bad_stable.get("ok") is False
    if not ok_bad_stable:
        failures.append(f"EIP7495 INVALID FAIL: {bad_stable}")
    results.append({"case": "eip7495_reject_undeclared_active_bit", "category": "eip7495_eip7916_interop", "passed": ok_bad_stable})

    summary = {
        "oracle": "ethereum/remerkleable + EIP-7495/EIP-7916 Python Spec Oracle",
        "total_cases": len(results),
        "valid_codec_htr_cases": len(valid_cases),
        "proof_interop_cases": len(proof_targets),
        "invalid_rejection_cases": len(invalid_cases),
        "slice_and_patch_cases": len(slice_cases) + len(patch_cases),
        "eip7495_eip7916_cases": 7 + 6 + 4,
        "passed": sum(1 for r in results if r["passed"]),
        "failed": len(failures),
        "results": results,
    }
    out_path = ROOT / "docs" / "interop-results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(
        f"remerkleable differential oracle: {summary['passed']}/{summary['total_cases']} passed, "
        f"{summary['failed']} failed "
        f"(valid={len(valid_cases)}, proofs={len(proof_targets)}, invalid={len(invalid_cases)})"
    )
    if failures:
        for f in failures:
            print("  ERROR:", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
