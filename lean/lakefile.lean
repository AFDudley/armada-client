import Lake
open Lake DSL

package armada_client where
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target]
lean_lib ArmadaClient where
