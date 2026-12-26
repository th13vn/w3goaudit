# Extract command examples

`defi-vault.sol` is a synthetic multi-contract fixture. It includes inherited
modifiers, helper calls and several externally callable functions. Use it to
compare source text with the structured, bounded evidence for a function.
Run these examples from the repository root:

```sh
./w3goaudit extract overview test-data/core/extract/defi-vault.sol
./w3goaudit extract source withdraw test-data/core/extract/defi-vault.sol --contract DeFiVault
./w3goaudit extract evidence --function "$PWD/test-data/core/extract/defi-vault.sol#DeFiVault.withdraw(uint256)" test-data/core/extract/defi-vault.sol
```

Use a canonical absolute path for the function ID. `extract diff` compares two
existing databases with `--db1` and `--db2`. For a navigable source packet use
[the review profile](../../../docs/usage.md#source-review-packet) instead.
