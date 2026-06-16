import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from crypto_helper import build_transaction_message, sha256_hash, verify_signature


BASE_DIR = Path(__file__).resolve().parent
BLOCKCHAIN_FILE = BASE_DIR / "blockchain.json"
KEYPAIRS_FILE = BASE_DIR / "keypairs.json"


@dataclass
class Block:
    index: int
    timestamp: str
    transactions: List[Dict[str, Any]]
    previous_hash: str
    nonce: int = 0
    hash: str = field(default="")

    def calculate_hash(self) -> str:
        block_payload = {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }
        return sha256_hash(json.dumps(block_payload, sort_keys=True, separators=(",", ":")))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "hash": self.hash,
            "nonce": self.nonce,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Block":
        return cls(
            index=int(data["index"]),
            timestamp=str(data["timestamp"]),
            transactions=list(data.get("transactions", [])),
            previous_hash=str(data["previous_hash"]),
            hash=str(data.get("hash", "")),
            nonce=int(data.get("nonce", 0)),
        )


class Blockchain:
    def __init__(self, blockchain_file: Path = BLOCKCHAIN_FILE, keypairs_file: Path = KEYPAIRS_FILE):
        self.blockchain_file = Path(blockchain_file)
        self.keypairs_file = Path(keypairs_file)
        self.chain: List[Block] = []
        self.pending_transactions: List[Dict[str, Any]] = []
        self.load_chain()
        if not self.chain:
            self.create_genesis_block()

    def create_genesis_block(self) -> Block:
        if self.chain:
            return self.chain[0]

        genesis = Block(
            index=0,
            timestamp=_utc_now(),
            transactions=[
                {
                    "type": "GENESIS",
                    "message": "Supply Chain Fraud Prevention Ledger initialized",
                }
            ],
            previous_hash="0",
            nonce=0,
        )
        genesis.hash = genesis.calculate_hash()
        self.chain = [genesis]
        self.save_chain()
        return genesis

    def load_chain(self) -> None:
        if not self.blockchain_file.exists() or self.blockchain_file.stat().st_size == 0:
            self.chain = []
            return

        try:
            with self.blockchain_file.open("r", encoding="utf-8") as file:
                raw_chain = json.load(file)
            if not isinstance(raw_chain, list):
                self.chain = []
                return
            self.chain = [Block.from_dict(block) for block in raw_chain]
        except (json.JSONDecodeError, OSError, KeyError, TypeError, ValueError):
            self.chain = []

    def save_chain(self) -> None:
        self.blockchain_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.blockchain_file.with_suffix(".json.tmp")
        with tmp_path.open("w", encoding="utf-8") as file:
            json.dump([block.to_dict() for block in self.chain], file, indent=2)
        os.replace(tmp_path, self.blockchain_file)

    def add_transaction(
        self,
        sender: str,
        receiver: str,
        encrypted_payload: str,
        order_id: str,
        status: str,
        signature: str,
        order_hash: str,
    ) -> Dict[str, Any]:
        public_key = self._get_public_key(sender)
        message = build_transaction_message(
            sender=sender,
            receiver=receiver,
            encrypted_payload=encrypted_payload,
            order_id=order_id,
            status=status,
            order_hash=order_hash,
        )

        if not verify_signature(public_key, message, signature):
            raise ValueError("RSA signature verification failed")

        transaction = {
            "sender": sender,
            "receiver": receiver,
            "order_id": order_id,
            "status": status,
            "encrypted_payload": encrypted_payload,
            "order_hash": order_hash,
            "signature": signature,
            "signature_validated": True,
            "created_at": _utc_now(),
        }
        self.pending_transactions.append(transaction)
        return transaction

    def mine_block(self, miner_address: str) -> Optional[Block]:
        self.load_chain()
        if not self.chain:
            self.create_genesis_block()

        if not self.pending_transactions:
            return None

        mined_transactions = list(self.pending_transactions)
        mined_transactions.append(
            {
                "type": "MINING_REWARD",
                "miner": miner_address,
                "message": "Block mined and transactions committed",
                "created_at": _utc_now(),
            }
        )

        last_block = self.chain[-1]
        block = Block(
            index=last_block.index + 1,
            timestamp=_utc_now(),
            transactions=mined_transactions,
            previous_hash=last_block.hash,
            nonce=0,
        )
        block.hash = block.calculate_hash()
        self.chain.append(block)
        self.pending_transactions = []
        self.save_chain()
        return block

    def is_chain_valid(self) -> Dict[str, Optional[int] | bool]:
        self.load_chain()
        if not self.chain:
            return {"valid": False, "tampered_block_index": None}

        for index, block in enumerate(self.chain):
            recalculated_hash = block.calculate_hash()
            if block.hash != recalculated_hash:
                return {"valid": False, "tampered_block_index": block.index}

            if index == 0:
                if block.previous_hash != "0":
                    return {"valid": False, "tampered_block_index": block.index}
                continue

            previous_block = self.chain[index - 1]
            if block.previous_hash != previous_block.hash:
                return {"valid": False, "tampered_block_index": block.index}

        return {"valid": True, "tampered_block_index": None}

    def resolve_tampering(self) -> Dict[str, Any]:
        validation = self.is_chain_valid()
        if validation["valid"]:
            return {
                "resolved": False,
                "message": "Chain is already valid; no tampering resolution was needed.",
                "tampered_block_index": None,
                "removed_block_indices": [],
                "chain_length": len(self.chain),
            }

        tampered_block_index = validation["tampered_block_index"]
        if tampered_block_index is None:
            self.chain = []
            self.create_genesis_block()
            return {
                "resolved": True,
                "message": "Chain file was unreadable; a new genesis chain was created.",
                "tampered_block_index": None,
                "removed_block_indices": [],
                "chain_length": len(self.chain),
            }

        removed_blocks = [block.index for block in self.chain if block.index >= tampered_block_index]
        self.chain = [block for block in self.chain if block.index < tampered_block_index]
        if not self.chain:
            self.create_genesis_block()
        else:
            self.save_chain()

        return {
            "resolved": True,
            "message": "Tampered block and downstream blocks were quarantined from the active chain.",
            "tampered_block_index": tampered_block_index,
            "removed_block_indices": removed_blocks,
            "chain_length": len(self.chain),
        }

    def to_dict(self) -> Dict[str, Any]:
        self.load_chain()
        return {
            "chain": [block.to_dict() for block in self.chain],
            "pending_transactions": self.pending_transactions,
        }

    def _get_public_key(self, role: str) -> str:
        if not self.keypairs_file.exists():
            raise FileNotFoundError("keypairs.json has not been initialized")

        with self.keypairs_file.open("r", encoding="utf-8") as file:
            keypairs = json.load(file)

        public_key = keypairs.get("roles", {}).get(role, {}).get("public_key")
        if not public_key:
            raise ValueError(f"No public key registered for sender role '{role}'")
        return public_key


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
