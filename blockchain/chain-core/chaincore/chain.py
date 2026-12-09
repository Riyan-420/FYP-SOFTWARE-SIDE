"""Talk to the CargoAnchor contract with web3.py (local Anvil or Sepolia, same code)."""
import json
import time

from web3 import Web3

from . import config

ARTIFACT = config.HERE / "out" / "CargoAnchor.sol" / "CargoAnchor.json"   # made by `forge build`


def load_artifact():
    if not ARTIFACT.exists():
        raise SystemExit("Contract not compiled yet: run `forge build` in chain-core/")
    a = json.loads(ARTIFACT.read_text())
    return a["abi"], a["bytecode"]["object"]


class Web3Chain:
    """Same small interface as tests/fake_chain.py: anchor(), lookup(), all_anchors()."""

    def __init__(self, rpc_url, private_key=None, address=None, from_block=0):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 60}))
        if not self.w3.is_connected():
            raise SystemExit(f"Cannot reach the chain at {rpc_url} (is anvil running?)")
        self.abi, self.bytecode = load_artifact()
        self.acct = self.w3.eth.account.from_key(private_key) if private_key else None
        self.chain_id = self.w3.eth.chain_id
        self.from_block = from_block
        self.address = Web3.to_checksum_address(address) if address else None
        self.contract = self.w3.eth.contract(address=self.address, abi=self.abi) if address else None

    @classmethod
    def from_env(cls, network="anvil", need_key=True, need_contract=True):
        """Connect to the chosen network and its contract (CONTRACT_<chain id> in the settings file)."""
        config.use_network(network)
        chain = cls(config.get("RPC_URL", "http://127.0.0.1:8545"), config.get("PRIVATE_KEY", required=need_key))
        addr, block = config.contract_for(chain.chain_id)
        if need_contract and not addr:
            raise SystemExit(f"No contract for chain id {chain.chain_id} yet: run python -m chaincore.deploy"
                             f" --network {network}")
        if addr:
            chain.address = Web3.to_checksum_address(addr)
            chain.contract = chain.w3.eth.contract(address=chain.address, abi=chain.abi)
            chain.from_block = block
        return chain

    def _send(self, fn):
        tx = fn.build_transaction({
            "from": self.acct.address,
            "nonce": self.w3.eth.get_transaction_count(self.acct.address, "pending"),
            "chainId": self.chain_id,
        })
        signed = self.acct.sign_transaction(tx)
        t0 = time.time()
        txh = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        rcpt = self.w3.eth.wait_for_transaction_receipt(txh, timeout=300)
        t1 = time.time()
        if rcpt.status != 1:
            raise RuntimeError(f"transaction {txh.hex()} reverted")
        return rcpt, t0, t1

    def deploy(self):
        c = self.w3.eth.contract(abi=self.abi, bytecode=self.bytecode)
        rcpt, _, _ = self._send(c.constructor())
        self.address = rcpt.contractAddress
        self.contract = self.w3.eth.contract(address=self.address, abi=self.abi)
        self.from_block = rcpt.blockNumber
        return self.address, rcpt.blockNumber, rcpt.gasUsed

    def anchor(self, record_hash: bytes, event_type: int) -> dict:
        rcpt, t0, t1 = self._send(self.contract.functions.anchor(record_hash, event_type))
        ev = self.contract.events.Anchored().process_receipt(rcpt)[0]["args"]
        return {"index": ev["index"], "tx": "0x" + rcpt.transactionHash.hex().removeprefix("0x"),
                "block": rcpt.blockNumber, "gas": rcpt.gasUsed, "submit": t0, "confirm": t1}

    def lookup(self, record_hash: bytes):
        """(time, event_type, index); index 0 means never anchored."""
        return tuple(self.contract.functions.anchoredAt(record_hash).call())

    def all_anchors(self, step=10_000):
        """Every hash ever sealed, from the contract's Anchored event log: [(hash_bytes, index)]."""
        end = self.w3.eth.block_number
        out = []
        for a in range(self.from_block, end + 1, step):
            logs = self.contract.events.Anchored().get_logs(from_block=a, to_block=min(a + step - 1, end))
            out += [(bytes(l["args"]["recordHash"]), l["args"]["index"]) for l in logs]
        return out
