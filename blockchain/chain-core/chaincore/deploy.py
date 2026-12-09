"""Deploy CargoAnchor and save its address for that chain (CONTRACT_<chain id>, CONTRACT_BLOCK_<chain id>).

    python -m chaincore.deploy                    # local Anvil chain
    python -m chaincore.deploy --network sepolia  # public test network (test-only wallet)

Anvil always deploys the first contract at the same address, so any old seal records kept for that
(chain, address) are cleared here; otherwise they would hide the new seals.
"""
import argparse

from . import config
from .batches import Manifest
from .chain import Web3Chain


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    config.add_net_args(ap)
    config.add_db_args(ap)
    args = ap.parse_args()
    chain = Web3Chain.from_env(args.network, need_contract=False)
    addr, block, gas = chain.deploy()
    print(f"CargoAnchor deployed at {addr} (chain id {chain.chain_id}, block {block}, gas {gas})")
    config.save({f"CONTRACT_{chain.chain_id}": addr, f"CONTRACT_BLOCK_{chain.chain_id}": block})
    m = Manifest(config.resolve_db(args), chain.chain_id, addr)
    m.forget()
    m.close()
    print(f"saved CONTRACT_{chain.chain_id} in {config.env_file()}; cleared old seal records for this address")
    if chain.chain_id == 11155111:
        print(f"public view: https://sepolia.etherscan.io/address/{addr}")


if __name__ == "__main__":
    main()
