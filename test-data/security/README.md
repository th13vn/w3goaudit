# security/

W3GoAudit-native fixtures for the official security detectors in
[`../../templates/official/`](../../templates/official/).

## Layout

The Solidity files in this directory and `authorization-runtime/` are
synthetic inputs. Some test an engine capability without a corresponding
shipped detector. The [official rules](../../templates/official/) are the
source of truth for the detector inventory.

| Area | Fixtures and checks |
| --- | --- |
| Callers and inheritance | `authorization-runtime/` and `user-controlled-caller-identity.sol` cover principal checks, overrides, callbacks, missing context and helper resolution. |
| Calls and accounting | `arbitrary-low-level-call.sol`, `arbitrary-send-eth.sol`, `arbitrary-transferfrom.sol` and `dataflow.sol` check targets, forwarded parameters and fixed or constrained inputs. |
| External interactions | `amm-integration.sol`, `reentrancy*.sol`, `readonly-reentrancy.sol` and `token-callback-reentrancy.sol` cover ordering, guards and callback boundaries. |
| Parsing and expressions | `bidi-characters.sol` contains intentional directional controls. Preserve them. `boolean-cst.sol`, `encode-packed-collision.sol`, `incorrect-exp.sol` and `unchecked-arithmetic.sol` exercise expression checks. |
| Entry points | `tx-origin-auth.sol`, `selfdestruct-unprotected.sol`, `unprotected-initializer.sol` and `unrestricted-transferownership.sol` pair guarded and unguarded paths. |
| Other regression inputs | `oracle-pricing.sol`, `proxy-storage-collision.sol` and `ecdsa-recover-malleable.sol` exercise distinct analysis cases. |

## Used by

- Focused `pkg/engine/*_test.go` regressions (taint, reentrancy sequences,
  unchecked arithmetic, arbitrary ETH transfer, and detector edge cases)
- The documented full-pack scan:
  `w3goaudit test-data/security/ --template templates/official/`
