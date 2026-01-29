LCFuzz
======

A novel smart contract fuzzing tool designed to overcome the limitations imposed by long constraint chains. LCFuzz employs evolutionary fuzzing enhanced with static analysis, symbolic taint analysis, and a multi-level energy scheduling mechanism to achieve higher code and branch coverage and more effective vulnerability detection in Ethereum smart contracts.


## Prerequisites

- Python 3.8+
- [solc](https://docs.soliditylang.org/en/latest/installing-solidity.html) (Solidity compiler, managed via `py-solc-x`)
- [Slither](https://github.com/crytic/slither) (static analysis framework)
- [Z3 Solver](https://github.com/Z3Prover/z3) (SMT solver for constraint solving)
- [py-evm](https://github.com/ethereum/py-evm) (Python Ethereum VM implementation)

### Install Dependencies

```bash
pip install py-solc-x eth-utils eth-abi z3-solver slither-analyzer web3 numpy pandas psutil
```

Install the required Solidity compiler version:

```python
import solcx
solcx.install_solc('0.4.26')
```

## Usage

```bash
python3 fuzzer/main.py -s <solidity_file> -c <contract_name> --solc <solc_version> --evm <evm_version>
```

### Examples

Fuzz a contract for 20 generations:

```bash
python3 fuzzer/main.py -s examples/RemiCoin/contracts/RemiCoin.sol -c RemiCoin --solc v0.4.26 --evm byzantium -g 20
```

### Update
More information is comming soon.
