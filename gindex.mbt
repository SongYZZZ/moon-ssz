///|
/// Maximum supported generalized index depth (keeps `1UL << depth` safely inside `UInt64`).
pub const MAX_GINDEX_DEPTH : Int32 = 62

///|
/// Validate that `gindex` is positive (`>= 1`) and within `max_depth`.
fn check_gindex(gindex : UInt64, max_depth : Int32) -> Int32 raise {
  if gindex == 0UL {
    raise make_error(
      Gindex,
      InvalidGindex,
      0,
      "",
      "generalized index must be >= 1, got 0",
    )
  }
  let depth = u64_bit_length(gindex) - 1
  if depth > max_depth {
    raise make_error(
      Gindex,
      GindexOverflow,
      0,
      "",
      "generalized index depth \{depth} exceeds max \{max_depth}",
    )
  }
  depth
}

///|
/// Return the depth (`floor(log2(index))`) of a generalized index.
pub fn get_generalized_index_length(index : UInt64) -> Result[Int32, SszError] {
  Ok(check_gindex(index, MAX_GINDEX_DEPTH)) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Return the bit at `position` (0 = LSB) of `index` per Ethereum SSZ Merkle Proofs spec.
pub fn get_generalized_index_bit(
  index : UInt64,
  position : Int32,
) -> Result[Bool, SszError] {
  try {
    let _ = check_gindex(index, MAX_GINDEX_DEPTH)
    if position < 0 || position > 63 {
      raise make_error(
        Gindex,
        InvalidGindex,
        0,
        "",
        "bit position must be in 0..63, got \{position}",
      )
    }
    Ok(((index >> position) & 1UL) == 1UL)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Return the sibling generalized index (`index ^ 1`). Fails for root (`index == 1`) or `0`.
pub fn get_generalized_index_sibling(
  index : UInt64,
) -> Result[UInt64, SszError] {
  if index <= 1UL {
    return Err(
      make_error(
        Gindex,
        InvalidGindex,
        0,
        "",
        "generalized index \{index} has no sibling",
      ),
    )
  }
  Ok(index ^ 1UL)
}

///|
/// Return the parent generalized index (`index >> 1`). Fails for root (`index == 1`) or `0`.
pub fn get_generalized_index_parent(index : UInt64) -> Result[UInt64, SszError] {
  if index <= 1UL {
    return Err(
      make_error(
        Gindex,
        InvalidGindex,
        0,
        "",
        "generalized index \{index} has no parent",
      ),
    )
  }
  Ok(index >> 1)
}

///|
/// Return the left (`right_side = false`) or right (`right_side = true`) child generalized index
/// with overflow checking.
pub fn get_generalized_index_child(
  index : UInt64,
  right_side : Bool,
) -> Result[UInt64, SszError] {
  try {
    let d = check_gindex(index, MAX_GINDEX_DEPTH)
    if d + 1 > MAX_GINDEX_DEPTH {
      raise make_error(
        Gindex,
        GindexOverflow,
        0,
        "",
        "child of generalized index \{index} overflows max depth \{MAX_GINDEX_DEPTH}",
      )
    }
    let child = (index << 1) | (if right_side { 1UL } else { 0UL })
    Ok(child)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Construct a generalized index at `(depth, chunk_index)` as `(1 << depth) + chunk_index`,
/// with strict bounds and overflow checks.
pub fn get_generalized_index_from_chunk(
  depth : Int32,
  chunk_index : UInt64,
) -> Result[UInt64, SszError] {
  if depth < 0 || depth > MAX_GINDEX_DEPTH {
    return Err(
      make_error(
        Gindex,
        GindexOverflow,
        0,
        "",
        "depth \{depth} out of range 0..\{MAX_GINDEX_DEPTH}",
      ),
    )
  }
  let base : UInt64 = 1UL << depth
  if chunk_index >= base {
    return Err(
      make_error(
        Gindex,
        InvalidGindex,
        0,
        "",
        "chunk_index \{chunk_index} exceeds 2^\{depth} - 1",
      ),
    )
  }
  Ok(base + chunk_index)
}

///|
/// Concatenate a sequence of relative generalized indices into one composite index,
/// checking for overflow at every step.
pub fn concat_generalized_indices(
  indices : Array[UInt64],
) -> Result[UInt64, SszError] {
  try {
    let mut acc : UInt64 = 1UL
    let mut acc_depth = 0
    for idx in indices {
      let d = check_gindex(idx, MAX_GINDEX_DEPTH)
      if acc_depth + d > MAX_GINDEX_DEPTH {
        raise make_error(
          Gindex,
          GindexOverflow,
          0,
          "",
          "concatenated gindex depth \{acc_depth + d} exceeds max \{MAX_GINDEX_DEPTH}",
        )
      }
      if d > 0 {
        let mask = (1UL << d) - 1UL
        acc = (acc << d) | (idx & mask)
        acc_depth = acc_depth + d
      }
    }
    Ok(acc)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Return the bottom-up sibling branch indices needed to prove `tree_index`.
/// For `tree_index == 1` (root), returns `[]`.
pub fn get_branch_indices(
  tree_index : UInt64,
) -> Result[Array[UInt64], SszError] {
  try {
    let _ = check_gindex(tree_index, MAX_GINDEX_DEPTH)
    let out : Array[UInt64] = []
    let mut cur = tree_index
    while cur > 1UL {
      out.push(cur ^ 1UL)
      cur = cur >> 1
    }
    Ok(out)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Return the bottom-up ancestor path indices from `tree_index` up to (excluding) root `1`.
/// For `tree_index == 1` (root), returns `[]`.
pub fn get_path_indices(tree_index : UInt64) -> Result[Array[UInt64], SszError] {
  try {
    let _ = check_gindex(tree_index, MAX_GINDEX_DEPTH)
    let out : Array[UInt64] = []
    let mut cur = tree_index
    while cur > 1UL {
      out.push(cur)
      cur = cur >> 1
    }
    Ok(out)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Sort an array of `UInt64` in strictly descending order in place.
fn sort_u64_desc(arr : Array[UInt64]) -> Unit {
  for i = 1; i < arr.length(); i = i + 1 {
    let key = arr[i]
    let mut j = i - 1
    while j >= 0 && arr[j] < key {
      arr[j + 1] = arr[j]
      j = j - 1
    }
    arr[j + 1] = key
  }
}

///|
/// Compute the minimal deduplicated set of helper generalized indices required to
/// prove all `indices` simultaneously, sorted in descending order per Ethereum SSZ
/// Merkle Multi-Proof specification (`get_helper_indices`).
pub fn get_helper_indices(
  indices : Array[UInt64],
) -> Result[Array[UInt64], SszError] {
  get_helper_indices_with_budget(indices, SszBudget::default())
}

///|
/// Compute minimal helper generalized indices under an explicit `SszBudget`.
pub fn get_helper_indices_with_budget(
  indices : Array[UInt64],
  budget : SszBudget,
) -> Result[Array[UInt64], SszError] {
  try {
    validate_budget_inner(budget)
    if indices.length() == 0 {
      raise make_error(
        Gindex,
        InvalidGindex,
        0,
        "",
        "get_helper_indices requires at least one generalized index",
      )
    }
    let path_set : Map[UInt64, Bool] = Map([])
    let helper_set : Map[UInt64, Bool] = Map([])
    for idx in indices {
      let _ = check_gindex(idx, budget.max_gindex_depth)
      let mut cur = idx
      while cur > 1UL {
        path_set.set(cur, true)
        helper_set.set(cur ^ 1UL, true)
        cur = cur >> 1
      }
    }
    let helpers : Array[UInt64] = []
    helper_set.each(fn(k, _v) { if !path_set.contains(k) { helpers.push(k) } })
    if helpers.length() > budget.max_proof_nodes {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "",
        "helper index count \{helpers.length()} exceeds budget max_proof_nodes \{budget.max_proof_nodes}",
      )
    }
    sort_u64_desc(helpers)
    Ok(helpers)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}
