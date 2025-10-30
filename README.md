## Rust ZKP Experiments
This is primarily just me screwing around with Rust to see if I can do ZKP entirely in Rust without needing to use Circom.

## Examples you'll find
All examples can be found in `src/bin`, in which you will find the following examples:
- `basic` - A basic circuit that utilises bit decomposition
- `merkle` - A basic circuit that can verify an extremely simple merkle tree

## How to Run
`arkworks` doesn't need a ptau file so you can pretty much just use `cargo run` on the respective binaries to get them to run.
