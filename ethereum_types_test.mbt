// Realistic Ethereum Consensus Specification container schemas and light-client proof workflows.

///|
fn fork_schema() -> SszType {
  ssz_container("Fork", [
    ssz_field("previous_version", ssz_byte_vector(4)),
    ssz_field("current_version", ssz_byte_vector(4)),
    ssz_field("epoch", ssz_uint64()),
  ])
}

///|
fn eth1_data_schema() -> SszType {
  ssz_container("Eth1Data", [
    ssz_field("deposit_root", ssz_byte_vector(32)),
    ssz_field("deposit_count", ssz_uint64()),
    ssz_field("block_hash", ssz_byte_vector(32)),
  ])
}

///|
fn withdrawal_schema() -> SszType {
  ssz_container("Withdrawal", [
    ssz_field("index", ssz_uint64()),
    ssz_field("validator_index", ssz_uint64()),
    ssz_field("address", ssz_byte_vector(20)),
    ssz_field("amount", ssz_uint64()),
  ])
}

///|
fn sync_aggregate_schema() -> SszType {
  ssz_container("SyncAggregate", [
    ssz_field("sync_committee_bits", ssz_bitvector(512)),
    ssz_field("sync_committee_signature", ssz_byte_vector(96)),
  ])
}

///|
fn deposit_data_schema() -> SszType {
  ssz_container("DepositData", [
    ssz_field("pubkey", ssz_byte_vector(48)),
    ssz_field("withdrawal_credentials", ssz_byte_vector(32)),
    ssz_field("amount", ssz_uint64()),
    ssz_field("signature", ssz_byte_vector(96)),
  ])
}

///|
fn beacon_header_schema() -> SszType {
  ssz_container("BeaconBlockHeader", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
  ])
}

///|
fn execution_header_schema() -> SszType {
  ssz_container("ExecutionPayloadHeader", [
    ssz_field("parent_hash", ssz_byte_vector(32)),
    ssz_field("fee_recipient", ssz_byte_vector(20)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("receipts_root", ssz_byte_vector(32)),
    ssz_field("logs_bloom", ssz_byte_vector(256)),
    ssz_field("prev_randao", ssz_byte_vector(32)),
    ssz_field("block_number", ssz_uint64()),
    ssz_field("gas_limit", ssz_uint64()),
    ssz_field("gas_used", ssz_uint64()),
    ssz_field("timestamp", ssz_uint64()),
    ssz_field("extra_data", ssz_byte_list(32UL)),
    ssz_field("base_fee_per_gas", ssz_uint256()),
    ssz_field("block_hash", ssz_byte_vector(32)),
    ssz_field("transactions_root", ssz_byte_vector(32)),
    ssz_field("withdrawals_root", ssz_byte_vector(32)),
  ])
}

///|
test "ethereum: Fork fixed size 16 bytes and round-trip" {
  let ty = fork_schema()
  match ty.fixed_byte_length() {
    Some(n) => inspect(n, content="16")
    None => assert_true(false)
  }
  let v = val_container([
    ("previous_version", val_bytes([b'\x03', b'\x00', b'\x00', b'\x00'])),
    ("current_version", val_bytes([b'\x04', b'\x00', b'\x00', b'\x00'])),
    ("epoch", val_uint64(269568UL)),
  ])
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="16")
  assert_true(must_decode(ty, enc).equal(v))
}

///|
test "ethereum: Fork path proofs for previous_version and epoch" {
  let ty = fork_schema()
  let v = val_container([
    ("previous_version", val_bytes([b'\x03', b'\x00', b'\x00', b'\x00'])),
    ("current_version", val_bytes([b'\x04', b'\x00', b'\x00', b'\x00'])),
    ("epoch", val_uint64(269568UL)),
  ])
  let root = must_root(ty, v)
  let mp = match prove_paths(ty, v, ["previous_version", "epoch"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: Eth1Data fixed size 72 bytes and Merkle proof" {
  let ty = eth1_data_schema()
  match ty.fixed_byte_length() {
    Some(n) => inspect(n, content="72")
    None => assert_true(false)
  }
  let dr = zero_bytes(32)
  dr[0] = b'\x12'
  let bh = zero_bytes(32)
  bh[31] = b'\x34'
  let v = val_container([
    ("deposit_root", val_bytes(dr)),
    ("deposit_count", val_uint64(1_500_000UL)),
    ("block_hash", val_bytes(bh)),
  ])
  let enc = must_encode(ty, v)
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  let p = match prove_by_path(ty, v, "block_hash") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(p.leaf, bh))
  match verify_single_proof(p, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: Withdrawal fixed size 44 bytes and list round-trip" {
  let w_ty = withdrawal_schema()
  match w_ty.fixed_byte_length() {
    Some(n) => inspect(n, content="44")
    None => assert_true(false)
  }
  let list_ty = ssz_list(w_ty, 16UL)
  let addr = zero_bytes(20)
  addr[19] = b'\xee'
  let w = val_container([
    ("index", val_uint64(100UL)),
    ("validator_index", val_uint64(500UL)),
    ("address", val_bytes(addr)),
    ("amount", val_uint64(32_000_000_000UL)),
  ])
  let lval = val_seq([w, w])
  let enc = must_encode(list_ty, lval)
  inspect(enc.length(), content="88")
  assert_true(must_decode(list_ty, enc).equal(lval))
  let root = must_root(list_ty, lval)
  let mp = match prove_paths(list_ty, lval, ["[1].amount", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: SyncAggregate fixed size 160 bytes (512 bits + 96-byte BLS sig)" {
  let ty = sync_aggregate_schema()
  match ty.fixed_byte_length() {
    Some(n) => inspect(n, content="160")
    None => assert_true(false)
  }
  let bits : Array[Bool] = []
  for i = 0; i < 512; i = i + 1 {
    bits.push(i % 4 != 0)
  }
  let sig = zero_bytes(96)
  sig[0] = b'\x88'
  sig[95] = b'\x99'
  let v = val_container([
    ("sync_committee_bits", val_bits(bits)),
    ("sync_committee_signature", val_bytes(sig)),
  ])
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="160")
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  let mp = match
    prove_paths(ty, v, ["sync_committee_bits[0]", "sync_committee_signature[2]"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: DepositData fixed size 184 bytes and pubkey chunk proofs" {
  let ty = deposit_data_schema()
  match ty.fixed_byte_length() {
    Some(n) => inspect(n, content="184")
    None => assert_true(false)
  }
  let pk = zero_bytes(48)
  pk[0] = b'\xaa'
  pk[47] = b'\xbb'
  let wc = zero_bytes(32)
  wc[0] = b'\x01'
  let sig = zero_bytes(96)
  sig[0] = b'\xcc'
  let v = val_container([
    ("pubkey", val_bytes(pk)),
    ("withdrawal_credentials", val_bytes(wc)),
    ("amount", val_uint64(32_000_000_000UL)),
    ("signature", val_bytes(sig)),
  ])
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="184")
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  let mp = match prove_paths(ty, v, ["pubkey[0]", "pubkey[1]", "amount"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: ExecutionPayloadHeader variable container encode, decode, HTR, and MultiProof" {
  let ty = execution_header_schema()
  assert_true(ty.is_variable_size())
  let dv = match default_value(ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, dv)
  assert_true(must_decode(ty, enc).equal(dv))
  let root = must_root(ty, dv)
  // Prove block_number, gas_used, base_fee_per_gas, block_hash, and extra_data.__length__!
  let mp = match
    prove_paths(ty, dv, [
      "block_number", "gas_used", "base_fee_per_gas", "block_hash", "extra_data.__length__",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="ExecutionPayloadHeader multiproof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: ExecutionPayloadHeader MerkleCache incremental base_fee and block_hash update" {
  let ty = execution_header_schema()
  let dv = match default_value(ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let cache = match MerkleCache::new(ty, dv) {
    Ok(c) => c
    Err(e) => abort(e.to_display())
  }
  let fee = match UInt256::from_decimal("25000000000") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let r1 = match cache.update_field("base_fee_per_gas", val_uint256(fee)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let pf = match cache.prove_field("base_fee_per_gas") {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_single_proof(pf, r1) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: SignedBeaconBlockHeader fixed size 208 bytes and signature chunk proof" {
  let ty = ssz_container("SignedBeaconBlockHeader", [
    ssz_field("message", beacon_header_schema()),
    ssz_field("signature", ssz_byte_vector(96)),
  ])
  match ty.fixed_byte_length() {
    Some(n) => inspect(n, content="208")
    None => assert_true(false)
  }
  let dv = match default_value(ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, dv)
  inspect(enc.length(), content="208")
  assert_true(must_decode(ty, enc).equal(dv))
  let root = must_root(ty, dv)
  let mp = match
    prove_paths(ty, dv, ["message.slot", "message.state_root", "signature[0]"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: HistoricalSummary container and sparse 2^24 list proof" {
  let hs_ty = ssz_container("HistoricalSummary", [
    ssz_field("block_summary_root", ssz_byte_vector(32)),
    ssz_field("state_summary_root", ssz_byte_vector(32)),
  ])
  let list_ty = ssz_list(hs_ty, 16_777_216UL)
  let bsr = zero_bytes(32)
  bsr[0] = b'\xde'
  let ssr = zero_bytes(32)
  ssr[0] = b'\xad'
  let item = val_container([
    ("block_summary_root", val_bytes(bsr)),
    ("state_summary_root", val_bytes(ssr)),
  ])
  let lval = val_seq([item])
  let root = must_root(list_ty, lval)
  let mp = match
    prove_paths(list_ty, lval, [
      "[0].block_summary_root", "[0].state_summary_root", "__length__",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  // 2^24 has depth 24; item 0 siblings share all 24 zero hashes above item 0!
  inspect(mp.helpers.length(), content="24")
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: LightClientHeader nested container gindex matches beacon spec" {
  let lc_ty = ssz_container("LightClientHeader", [
    ssz_field("beacon", beacon_header_schema()),
    ssz_field("execution", execution_header_schema()),
    ssz_field("execution_branch", ssz_vector(ssz_byte_vector(32), 4)),
  ])
  // LightClientHeader has 3 fields -> depth 2 -> beacon=4, execution=5, execution_branch=6
  // beacon.state_root is field 3 of 5 (depth 3 -> rel 11) -> concat(4, 11) = (4 << 3) + 3 = 35!
  match compile_path(lc_ty, "beacon.state_root") {
    Ok(g) => inspect(g, content="35")
    Err(e) => abort(e.to_display())
  }
  // execution.block_hash is field 12 of 15 (depth 4 -> rel 28) -> concat(5, 28) = (5 << 4) + 12 = 92!
  match compile_path(lc_ty, "execution.block_hash") {
    Ok(g) => inspect(g, content="92")
    Err(e) => abort(e.to_display())
  }
  let dv = match default_value(lc_ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let root = must_root(lc_ty, dv)
  let mp = match
    prove_paths(lc_ty, dv, [
      "beacon.state_root", "execution.block_hash", "execution_branch[3]",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: EIP-7495 StableTransaction upgrade preserves gindices and proofs" {
  let legacy_tx = ssz_stable_container(
    "StableTx",
    [
      ssz_field("nonce", ssz_uint64()),
      ssz_field("gas_price", ssz_uint256()),
      ssz_field("gas_limit", ssz_uint64()),
      ssz_field("to", ssz_byte_vector(20)),
      ssz_field("value", ssz_uint256()),
      ssz_field("input", ssz_byte_list(1024UL)),
    ],
    16,
  )
  let eip1559_tx = ssz_stable_container(
    "StableTxV2",
    [
      ssz_field("nonce", ssz_uint64()),
      ssz_field("gas_price", ssz_uint256()),
      ssz_field("gas_limit", ssz_uint64()),
      ssz_field("to", ssz_byte_vector(20)),
      ssz_field("value", ssz_uint256()),
      ssz_field("input", ssz_byte_list(1024UL)),
      ssz_field("max_priority_fee_per_gas", ssz_uint256()),
      ssz_field("max_fee_per_gas", ssz_uint256()),
    ],
    16,
  )
  let g_val_1 = match compile_path(legacy_tx, "value") {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  let g_val_2 = match compile_path(eip1559_tx, "value") {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  assert_true(g_val_1 == g_val_2)
  let tx_v2 = val_stable_container([
    ("nonce", Some(val_uint64(12UL))),
    ("gas_price", None),
    ("gas_limit", Some(val_uint64(21000UL))),
    ("to", Some(val_bytes(zero_bytes(20)))),
    ("value", Some(val_uint256(UInt256::from_uint64(1_000_000UL)))),
    ("input", Some(val_bytes([]))),
    (
      "max_priority_fee_per_gas",
      Some(val_uint256(UInt256::from_uint64(2_000_000_000UL))),
    ),
    (
      "max_fee_per_gas",
      Some(val_uint256(UInt256::from_uint64(30_000_000_000UL))),
    ),
  ])
  let enc = must_encode(eip1559_tx, tx_v2)
  assert_true(must_decode(eip1559_tx, enc).equal(tx_v2))
  let root = must_root(eip1559_tx, tx_v2)
  let mp = match
    prove_paths(eip1559_tx, tx_v2, [
      "nonce", "value", "max_fee_per_gas", "__active_fields__",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: EIP-7916 ProgressiveList of Withdrawal containers round-trip and proof" {
  let ty = ssz_progressive_list(withdrawal_schema())
  let items : Array[SszValue] = []
  for i = 0; i < 7; i = i + 1 {
    let addr = zero_bytes(20)
    addr[0] = (i + 1).to_byte()
    items.push(
      val_container([
        ("index", val_uint64(i.to_uint64())),
        ("validator_index", val_uint64((i * 10).to_uint64())),
        ("address", val_bytes(addr)),
        ("amount", val_uint64((1000 + i).to_uint64())),
      ]),
    )
  }
  let v = val_seq(items)
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="308")
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  let mp = match
    prove_paths(ty, v, [
      "[0].amount", "[3].validator_index", "[6].index", "__length__",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "ethereum: BeaconBlockHeader JSON round-trip matches canonical SSZ root" {
  let schema_json =
    #|{"kind":"container","name":"BeaconBlockHeader","fields":[{"name":"slot","type":"uint64"},{"name":"proposer_index","type":"uint64"},{"name":"parent_root","type":"bytes32"},{"name":"state_root","type":"bytes32"},{"name":"body_root","type":"bytes32"}]}
  let val_json =
    #|{"slot":"1234567","proposer_index":"42","parent_root":"0x0101010101010101010101010101010101010101010101010101010101010101","state_root":"0x0202020202020202020202020202020202020202020202020202020202020202","body_root":"0x0303030303030303030303030303030303030303030303030303030303030303"}
  let ty = match parse_schema_json(schema_json) {
    Ok(t) => t
    Err(e) => abort(e.to_display())
  }
  let v = match value_from_json(ty, val_json) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, v)
  let dec = must_decode(ty, enc)
  assert_true(bytes_equal(must_root(ty, v), must_root(ty, dec)))
}
