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

///|
/// Multi-leaf SSZ Merkle proof verifying multiple generalized indices with a minimal
/// deduplicated set of helper hashes (`get_helper_indices`).
pub struct MultiProof {
  gindices : Array[UInt64]
  leaves : Array[Array[Byte]]
  helpers : Array[Array[Byte]]
}

///|
pub fn MultiProof::new(
  gindices : Array[UInt64],
  leaves : Array[Array[Byte]],
  helpers : Array[Array[Byte]],
) -> MultiProof {
  { gindices, leaves, helpers }
}

///|
pub fn MultiProof::to_json(self : MultiProof) -> String {
  let sb = StringBuilder::new()
  sb.write_string("{\"gindices\":[")
  for i = 0; i < self.gindices.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(self.gindices[i].to_string())
    sb.write_char('"')
  }
  sb.write_string("],\"leaves\":[")
  for i = 0; i < self.leaves.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(bytes_to_hex(self.leaves[i]))
    sb.write_char('"')
  }
  sb.write_string("],\"helpers\":[")
  for i = 0; i < self.helpers.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(bytes_to_hex(self.helpers[i]))
    sb.write_char('"')
  }
  sb.write_string("]}")
  sb.to_string()
}

///|
/// Recompute the Merkle root from multiple target leaves, helper hashes, and target generalized indices.
pub fn calculate_multi_merkle_root(
  leaves : Array[Array[Byte]],
  helpers : Array[Array[Byte]],
  indices : Array[UInt64],
) -> Result[Array[Byte], SszError] {
  calculate_multi_merkle_root_with_budget(
    leaves,
    helpers,
    indices,
    SszBudget::default(),
  )
}

///|
/// Recompute the Merkle root for a Multi-Proof under an explicit `SszBudget`.
pub fn calculate_multi_merkle_root_with_budget(
  leaves : Array[Array[Byte]],
  helpers : Array[Array[Byte]],
  indices : Array[UInt64],
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    if indices.length() == 0 {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "",
        "multi-proof requires at least one generalized index",
      )
    }
    if leaves.length() != indices.length() {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "",
        "leaves count \{leaves.length()} does not match gindices count \{indices.length()}",
      )
    }
    if leaves.length() + helpers.length() > budget.max_proof_nodes {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "",
        "total proof nodes \{leaves.length() + helpers.length()} exceeds budget max_proof_nodes \{budget.max_proof_nodes}",
      )
    }
    let helper_indices = match get_helper_indices_with_budget(indices, budget) {
      Ok(arr) => arr
      Err(e) => raise e
    }
    if helpers.length() != helper_indices.length() {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "helpers",
        "helpers count \{helpers.length()} does not match required helper index count \{helper_indices.length()}",
      )
    }
    let objects : Map[UInt64, Array[Byte]] = Map([])
    let active : Map[UInt64, Bool] = Map([])
    for i = 0; i < indices.length(); i = i + 1 {
      let idx = indices[i]
      let leaf = leaves[i]
      if leaf.length() != 32 {
        raise make_error(
          Proof,
          InvalidProof,
          0,
          "leaves[\{i}]",
          "multi-proof leaf \{i} must be 32 bytes, got \{leaf.length()}",
        )
      }
      match objects.get(idx) {
        Some(prev) =>
          if !bytes_equal(prev, leaf) {
            raise make_error(
              Proof,
              InvalidProof,
              0,
              "leaves[\{i}]",
              "conflicting duplicate leaf for gindex \{idx}",
            )
          }
        None => {
          objects.set(idx, clone_bytes(leaf))
          active.set(idx, true)
        }
      }
    }
    for i = 0; i < helper_indices.length(); i = i + 1 {
      let hidx = helper_indices[i]
      let hnode = helpers[i]
      if hnode.length() != 32 {
        raise make_error(
          Proof,
          InvalidProof,
          0,
          "helpers[\{i}]",
          "multi-proof helper \{i} must be 32 bytes, got \{hnode.length()}",
        )
      }
      objects.set(hidx, clone_bytes(hnode))
      active.set(hidx, true)
    }
    // Fold bottom-up by always selecting the largest active gindex > 1.
    while true {
      let mut max_k : UInt64 = 0UL
      active.each(fn(k, _v) { if k > max_k { max_k = k } })
      if max_k <= 1UL {
        break
      }
      let sibling = max_k ^ 1UL
      let parent = max_k >> 1
      let node_k = match objects.get(max_k) {
        Some(n) => n
        None =>
          raise make_error(
            Proof,
            InvalidProof,
            0,
            "",
            "missing node at gindex \{max_k}",
          )
      }
      let node_sib = match objects.get(sibling) {
        Some(n) => n
        None =>
          raise make_error(
            Proof,
            InvalidProof,
            0,
            "",
            "missing sibling node at gindex \{sibling} for \{max_k}",
          )
      }
      let computed = if (max_k & 1UL) == 1UL {
        sha256_pair_unchecked(node_sib, node_k)
      } else {
        sha256_pair_unchecked(node_k, node_sib)
      }
      active.remove(max_k)
      active.remove(sibling)
      match objects.get(parent) {
        Some(existing) =>
          if !bytes_equal(existing, computed) {
            raise make_error(
              Proof,
              InvalidProof,
              0,
              "",
              "inconsistent ancestor node at gindex \{parent}",
            )
          }
        None => {
          objects.set(parent, computed)
          active.set(parent, true)
        }
      }
    }
    match objects.get(1UL) {
      Some(root) => Ok(clone_bytes(root))
      None =>
        raise make_error(
          Proof,
          InvalidProof,
          0,
          "",
          "multi-proof did not reach Merkle root (gindex 1)",
        )
    }
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Generate a minimal `MultiProof` for `gindices` against `(ty, val)` using default budget.
pub fn create_multi_proof(
  ty : SszType,
  val : SszValue,
  gindices : Array[UInt64],
) -> Result[MultiProof, SszError] {
  create_multi_proof_with_budget(ty, val, gindices, SszBudget::default())
}

///|
/// Generate a minimal `MultiProof` for `gindices` under an explicit `SszBudget`.
pub fn create_multi_proof_with_budget(
  ty : SszType,
  val : SszValue,
  gindices : Array[UInt64],
  budget : SszBudget,
) -> Result[MultiProof, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    if gindices.length() == 0 {
      raise make_error(
        Proof,
        InvalidProof,
        0,
        "",
        "create_multi_proof requires at least one gindex",
      )
    }
    let helper_indices = match
      get_helper_indices_with_budget(gindices, budget) {
      Ok(arr) => arr
      Err(e) => raise e
    }
    if gindices.length() + helper_indices.length() > budget.max_proof_nodes {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "",
        "multi-proof total nodes exceed budget max_proof_nodes",
      )
    }
    let leaves : Array[Array[Byte]] = []
    for g in gindices {
      let bits = gindex_to_bits(g)
      leaves.push(resolve_node_by_bits(ty, val, bits, 0, 0, budget, ""))
    }
    let helpers : Array[Array[Byte]] = []
    for h in helper_indices {
      let bits = gindex_to_bits(h)
      helpers.push(resolve_node_by_bits(ty, val, bits, 0, 0, budget, ""))
    }
    let out_gindices : Array[UInt64] = []
    for g in gindices {
      out_gindices.push(g)
    }
    Ok({ gindices: out_gindices, leaves, helpers })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Verify a `MultiProof` against `expected_root` (32 bytes).
pub fn verify_multi_proof(
  proof : MultiProof,
  expected_root : Array[Byte],
) -> Result[Bool, SszError] {
  verify_multi_proof_with_budget(proof, expected_root, SszBudget::default())
}

///|
/// Verify a `MultiProof` against `expected_root` under an explicit `SszBudget`.
pub fn verify_multi_proof_with_budget(
  proof : MultiProof,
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
    calculate_multi_merkle_root_with_budget(
      proof.leaves,
      proof.helpers,
      proof.gindices,
      budget,
    ) {
    Ok(computed) => Ok(bytes_equal(computed, expected_root))
    Err(e) => Err(e)
  }
}
