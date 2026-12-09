///|
/// Resource budget guarding decoding, Merkleization, and proof verification
/// against oversized inputs, deep nesting, or proof-node amplification.
pub struct SszBudget {
  max_bytes : Int32
  max_depth : Int32
  max_list_elements : Int32
  max_proof_nodes : Int32
  max_gindex_depth : Int32
}

///|
/// Default production resource budget.
pub fn SszBudget::default() -> SszBudget {
  {
    max_bytes: 16 * 1024 * 1024,
    max_depth: 64,
    max_list_elements: 1_048_576,
    max_proof_nodes: 4096,
    max_gindex_depth: 62,
  }
}

///|
/// Strict resource budget suited for untrusted browser/Wasm light clients.
pub fn SszBudget::strict() -> SszBudget {
  {
    max_bytes: 1024 * 1024,
    max_depth: 32,
    max_list_elements: 65536,
    max_proof_nodes: 512,
    max_gindex_depth: 60,
  }
}

///|
/// Construct a custom resource budget.
pub fn SszBudget::new(
  max_bytes : Int32,
  max_depth : Int32,
  max_list_elements : Int32,
  max_proof_nodes : Int32,
  max_gindex_depth : Int32,
) -> SszBudget {
  {
    max_bytes,
    max_depth,
    max_list_elements,
    max_proof_nodes,
    max_gindex_depth,
  }
}

///|
pub fn SszBudget::validate(self : SszBudget) -> Result[Unit, SszError] {
  try {
    validate_budget_inner(self)
    Ok(())
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn validate_budget_inner(budget : SszBudget) -> Unit raise {
  if budget.max_bytes <= 0 {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      "",
      "max_bytes must be positive",
    )
  }
  if budget.max_depth <= 0 {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      "",
      "max_depth must be positive",
    )
  }
  if budget.max_list_elements <= 0 {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      "",
      "max_list_elements must be positive",
    )
  }
  if budget.max_proof_nodes <= 0 {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      "",
      "max_proof_nodes must be positive",
    )
  }
  if budget.max_gindex_depth <= 0 || budget.max_gindex_depth > 62 {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      "",
      "max_gindex_depth must be between 1 and 62",
    )
  }
}

///|
pub fn SszBudget::to_string(self : SszBudget) -> String {
  "SszBudget(max_bytes=\{self.max_bytes}, max_depth=\{self.max_depth}, max_list_elements=\{self.max_list_elements}, max_proof_nodes=\{self.max_proof_nodes}, max_gindex_depth=\{self.max_gindex_depth})"
}
