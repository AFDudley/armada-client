# crates/daemon/testdata

Known-answer fixtures too large to inline readably in a `#[cfg(test)]` module.
`checkpoint_known_answer.hex` is the real `ethers::Interface(ArmadaNitroAdjudicator.json)
.encodeFunctionData("checkpoint", [fixedPart, proof, candidate])` encoding of
`nitro_abi.rs`'s own `encode_checkpoint_args_matches_a_real_ethers_interface_encoding`
test fixture values (see that test's own doc comment for how it was generated) —
`include_str!`ed and compared byte-for-byte against `checkpoint_selector() +
nitro_abi::encode_checkpoint_args(...)`'s own output.
