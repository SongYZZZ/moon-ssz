///|
/// Incremental Merkle tree cache for SSZ `Container` values.
/// Stores all layers of the container's top-level field Merkle tree so updating
/// a single field rehashes only that field plus O(log N) ancestor nodes.
pub struct MerkleCache {
  schema : SszType
  fields : Array[SszField]
  depth : Int32
  /// `layers[0]` holds leaf roots (length = 2^depth, zero-padded);
  /// `layers[depth][0]` holds the current container HashTreeRoot.
  layers : Array[Array[Array[Byte]]]
  mut updates : Int32
}

///|
/// Build a `MerkleCache` from a `Container` schema and initial `VContainer` value.
pub fn MerkleCache::new(
  schema : SszType,
  val : SszValue,
) -> Result[MerkleCache, SszError] {
  MerkleCache::new_with_budget(schema, val, SszBudget::default())
}

///|
/// Build a `MerkleCache` under an explicit `SszBudget`.
pub fn MerkleCache::new_with_budget(
  schema : SszType,
  val : SszValue,
  budget : SszBudget,
) -> Result[MerkleCache, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(schema, 0, budget.max_depth, "")
    match (schema, val) {
      (Container(name, fields), VContainer(entries)) => {
        if entries.length() != fields.length() {
          raise make_error(
            Merkle,
            TypeMismatch,
            0,
            "",
            "Container '\{name}' field count mismatch",
          )
        }
        let depth = merkle_tree_depth(fields.length().to_uint64())
        if depth > 20 || 1 << depth > budget.max_list_elements {
          raise make_error(
            Budget,
            BudgetExceeded,
            0,
            "",
            "Container '\{name}' field tree size exceeds MerkleCache budget",
          )
        }
        let leaf_slots = 1 << depth
        let base : Array[Array[Byte]] = []
        for i = 0; i < fields.length(); i = i + 1 {
          let f = fields[i]
          let (ename, eval) = entries[i]
          if ename != f.name {
            raise make_error(
              Merkle,
              TypeMismatch,
              0,
              f.name,
              "Container '\{name}' expected field '\{f.name}', got '\{ename}'",
            )
          }
          base.push(hash_tree_root_inner(f.field_type, eval, 1, budget, f.name))
        }
        while base.length() < leaf_slots {
          base.push(clone_bytes(zero_hash_inner(0)))
        }
        let layers : Array[Array[Array[Byte]]] = [base]
        let mut prev = base
        for _d = 0; _d < depth; _d = _d + 1 {
          let next : Array[Array[Byte]] = []
          let mut i = 0
          while i < prev.length() {
            next.push(sha256_pair_unchecked(prev[i], prev[i + 1]))
            i = i + 2
          }
          layers.push(next)
          prev = next
        }
        Ok({ schema, fields, depth, layers, updates: 0, })
      }
      _ =>
        raise make_error(
          Merkle,
          TypeMismatch,
          0,
          "",
          "MerkleCache requires a Container schema and VContainer value",
        )
    }
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Return the current cached 32-byte `HashTreeRoot` in O(1).
pub fn MerkleCache::root(self : MerkleCache) -> Array[Byte] {
  clone_bytes(self.layers[self.depth][0])
}

///|
/// Return the number of container fields tracked by this cache.
pub fn MerkleCache::field_count(self : MerkleCache) -> Int32 {
  self.fields.length()
}

///|
/// Return the number of incremental field updates applied since creation.
pub fn MerkleCache::update_count(self : MerkleCache) -> Int32 {
  self.updates
}

///|
fn MerkleCache::find_field_index(
  self : MerkleCache,
  field_name : String,
) -> Int32 raise {
  for i = 0; i < self.fields.length(); i = i + 1 {
    if self.fields[i].name == field_name {
      return i
    }
  }
  raise make_error(
    Path,
    InvalidPath,
    0,
    field_name,
    "field '\{field_name}' not found in MerkleCache",
  )
}

///|
/// Return the cached 32-byte root for a specific top-level field in O(1).
pub fn MerkleCache::field_root(
  self : MerkleCache,
  field_name : String,
) -> Result[Array[Byte], SszError] {
  try {
    let idx = self.find_field_index(field_name)
    Ok(clone_bytes(self.layers[0][idx]))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Incrementally update one field's value, recomputing only that field's root
/// and O(log N) ancestor nodes up to the container root.
pub fn MerkleCache::update_field(
  self : MerkleCache,
  field_name : String,
  new_val : SszValue,
) -> Result[Array[Byte], SszError] {
  self.update_field_with_budget(field_name, new_val, SszBudget::default())
}

///|
/// Incrementally update one field under an explicit `SszBudget`.
pub fn MerkleCache::update_field_with_budget(
  self : MerkleCache,
  field_name : String,
  new_val : SszValue,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    let idx = self.find_field_index(field_name)
    let f = self.fields[idx]
    let new_leaf = hash_tree_root_inner(
      f.field_type,
      new_val,
      1,
      budget,
      f.name,
    )
    self.layers[0][idx] = new_leaf
    let mut pos = idx
    for level = 0; level < self.depth; level = level + 1 {
      let sib = pos ^ 1
      let parent = pos >> 1
      let left_idx = if pos < sib { pos } else { sib }
      let right_idx = left_idx + 1
      self.layers[level + 1][parent] = sha256_pair_unchecked(
        self.layers[level][left_idx],
        self.layers[level][right_idx],
      )
      pos = parent
    }
    self.updates = self.updates + 1
    Ok(clone_bytes(self.layers[self.depth][0]))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Generate a `SingleProof` for a top-level field directly from cached Merkle layers in O(log N).
pub fn MerkleCache::prove_field(
  self : MerkleCache,
  field_name : String,
) -> Result[SingleProof, SszError] {
  try {
    let idx = self.find_field_index(field_name)
    let gindex = match
      get_generalized_index_from_chunk(self.depth, idx.to_uint64()) {
      Ok(g) => g
      Err(e) => raise e
    }
    let leaf = clone_bytes(self.layers[0][idx])
    let branch : Array[Array[Byte]] = []
    let mut pos = idx
    for level = 0; level < self.depth; level = level + 1 {
      branch.push(clone_bytes(self.layers[level][pos ^ 1]))
      pos = pos >> 1
    }
    Ok(SingleProof::new(gindex, leaf, branch))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}
