///|
/// Single-leaf SSZ Merkle proof for one generalized index.
pub struct SingleProof {
  gindex : UInt64
  leaf : Array[Byte]
  branch : Array[Array[Byte]]
}

///|
pub fn SingleProof::new(
  gindex : UInt64,
  leaf : Array[Byte],
  branch : Array[Array[Byte]],
) -> SingleProof {
  { gindex, leaf, branch }
}

///|
pub fn SingleProof::to_json(self : SingleProof) -> String {
  let sb = StringBuilder::new()
  sb.write_string("{\"gindex\":\"")
  sb.write_string(self.gindex.to_string())
  sb.write_string("\",\"leaf\":\"")
  sb.write_string(bytes_to_hex(self.leaf))
  sb.write_string("\",\"branch\":[")
  for i = 0; i < self.branch.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(bytes_to_hex(self.branch[i]))
    sb.write_char('"')
  }
  sb.write_string("]}")
  sb.to_string()
}

///|
/// Recompute the Merkle root from a single 32-byte `leaf`, its sibling `branch`, and `gindex`.
pub fn calculate_merkle_root(
  leaf : Array[Byte],
  branch : Array[Array[Byte]],
  gindex : UInt64,
) -> Result[Array[Byte], SszError] {
  calculate_merkle_root_with_budget(leaf, branch, gindex, SszBudget::default())
}

///|
/// Recompute the Merkle root for a single proof under an explicit `SszBudget`.
pub fn calculate_merkle_root_with_budget(
  leaf : Array[Byte],
  branch : Array[Array[Byte]],
  gindex : UInt64,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    let depth = check_gindex(gindex, budget.max_gindex_depth)
    if leaf.length() != 32 {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "leaf",
        "proof leaf must be 32 bytes, got \{leaf.length()}",
      )
    }
    if branch.length() > budget.max_proof_nodes {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "branch",
        "branch length \{branch.length()} exceeds budget max_proof_nodes \{budget.max_proof_nodes}",
      )
    }
    if branch.length() != depth {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "branch",
        "branch length \{branch.length()} does not match gindex depth \{depth}",
      )
    }
    let mut cur = clone_bytes(leaf)
    for i = 0; i < branch.length(); i = i + 1 {
      let sibling = branch[i]
      if sibling.length() != 32 {
        raise make_error(
          Proof,
          InvalidProof,
          0,
          "branch[\{i}]",
          "branch node \{i} must be 32 bytes, got \{sibling.length()}",
        )
      }
      let is_right = ((gindex >> i) & 1UL) == 1UL
      if is_right {
        cur = sha256_pair_unchecked(sibling, cur)
      } else {
        cur = sha256_pair_unchecked(cur, sibling)
      }
    }
    Ok(cur)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Generate a `SingleProof` for `gindex` against `(ty, val)` using default budget.
pub fn create_single_proof(
  ty : SszType,
  val : SszValue,
  gindex : UInt64,
) -> Result[SingleProof, SszError] {
  create_single_proof_with_budget(ty, val, gindex, SszBudget::default())
}

///|
/// Generate a `SingleProof` for `gindex` against `(ty, val)` under an explicit `SszBudget`.
pub fn create_single_proof_with_budget(
  ty : SszType,
  val : SszValue,
  gindex : UInt64,
  budget : SszBudget,
) -> Result[SingleProof, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    let _ = check_gindex(gindex, budget.max_gindex_depth)
    let branch_indices = match get_branch_indices(gindex) {
      Ok(arr) => arr
      Err(e) => raise e
    }
    if branch_indices.length() > budget.max_proof_nodes {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "",
        "proof branch count \{branch_indices.length()} exceeds budget max_proof_nodes",
      )
    }
    let leaf_bits = gindex_to_bits(gindex)
    let leaf = resolve_node_by_bits(ty, val, leaf_bits, 0, 0, budget, "")
    let branch : Array[Array[Byte]] = []
    for bi in branch_indices {
      let bbits = gindex_to_bits(bi)
      branch.push(resolve_node_by_bits(ty, val, bbits, 0, 0, budget, ""))
    }
    Ok({ gindex, leaf, branch })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Verify a `SingleProof` against `expected_root` (32 bytes).
pub fn verify_single_proof(
  proof : SingleProof,
  expected_root : Array[Byte],
) -> Result[Bool, SszError] {
  verify_single_proof_with_budget(proof, expected_root, SszBudget::default())
}

///|
/// Verify a `SingleProof` against `expected_root` under an explicit `SszBudget`.
pub fn verify_single_proof_with_budget(
  proof : SingleProof,
  expected_root : Array[Byte],
  budget : SszBudget,
) -> Result[Bool, SszError] {
  if expected_root.length() != 32 {
    return Err(
      make_error(
        Proof,
        InvalidProof,
        0,
        "expected_root",
        "expected_root must be 32 bytes, got \{expected_root.length()}",
      ),
    )
  }
  match
    calculate_merkle_root_with_budget(
      proof.leaf,
      proof.branch,
      proof.gindex,
      budget,
    ) {
    Ok(computed) => Ok(bytes_equal(computed, expected_root))
    Err(e) => Err(e)
  }
}
