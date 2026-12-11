import Lake
open Lake DSL

package armada_client where
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target]
lean_lib ArmadaClient where

@[default_target]
lean_exe conformance where
  root := `ArmadaClient.Conformance

@[default_target]
lean_exe metalexConformance where
  root := `ArmadaClient.MetalexConformance

@[default_target]
lean_exe hubSwapConformance where
  root := `ArmadaClient.HubSwapConformance
