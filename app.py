import json
import random
from pathlib import Path
from typing import Any, Dict

from flask import Flask, jsonify, render_template, request

from blockchain import BLOCKCHAIN_FILE, KEYPAIRS_FILE, Blockchain
from crypto_helper import (
    build_transaction_message,
    decrypt_text,
    encrypt_text,
    generate_fernet_key,
    generate_rsa_key_pair,
    sha256_hash,
    sign_message,
)


BASE_DIR = Path(__file__).resolve().parent
ROLES = ["Manufacturer", "Shipper", "Receiver"]
RECEIVER_BY_SENDER = {
    "Manufacturer": "Shipper",
    "Shipper": "Receiver",
    "Receiver": "Manufacturer",
}

app = Flask(__name__)
blockchain = Blockchain()


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/init")
def api_init():
    keypairs = load_or_create_keypairs()
    public_keys = {
        role: values["public_key"]
        for role, values in keypairs["roles"].items()
    }
    return jsonify(
        {
            "roles": ROLES,
            "public_keys": public_keys,
            "demo_aes_key": keypairs["fernet_key"],
        }
    )


@app.get("/api/chain")
def api_chain():
    return jsonify(blockchain.to_dict())


@app.post("/api/transaction/create")
def api_create_transaction():
    data = request.get_json(silent=True) or {}
    required_fields = ["customer_name", "address", "value", "order_id", "role"]
    missing_fields = [field for field in required_fields if not str(data.get(field, "")).strip()]
    if missing_fields:
        return jsonify({"error": f"Missing required fields: {', '.join(missing_fields)}"}), 400

    keypairs = load_or_create_keypairs()
    role = str(data["role"]).strip()
    if role not in ROLES:
        return jsonify({"error": f"Unknown role '{role}'"}), 400

    order_plaintext = json.dumps(
        {
            "order_id": str(data["order_id"]).strip(),
            "customer_name": str(data["customer_name"]).strip(),
            "address": str(data["address"]).strip(),
            "value": str(data["value"]).strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    encrypted_payload = encrypt_text(order_plaintext, keypairs["fernet_key"])
    order_hash = sha256_hash(order_plaintext)
    receiver = RECEIVER_BY_SENDER[role]
    status = "CREATED_BY_" + role.upper()

    message = build_transaction_message(
        sender=role,
        receiver=receiver,
        encrypted_payload=encrypted_payload,
        order_id=str(data["order_id"]).strip(),
        status=status,
        order_hash=order_hash,
    )
    signature = sign_message(keypairs["roles"][role]["private_key"], message)

    try:
        transaction = blockchain.add_transaction(
            sender=role,
            receiver=receiver,
            encrypted_payload=encrypted_payload,
            order_id=str(data["order_id"]).strip(),
            status=status,
            signature=signature,
            order_hash=order_hash,
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(
        {
            "message": "Transaction signed, encrypted, verified, and added to mempool",
            "transaction": transaction,
            "plaintext_hash": order_hash,
        }
    ), 201


@app.post("/api/transaction/status")
def api_update_transaction_status():
    data = request.get_json(silent=True) or {}
    required_fields = ["order_id", "order_hash", "role", "status"]
    missing_fields = [field for field in required_fields if not str(data.get(field, "")).strip()]
    if missing_fields:
        return jsonify({"error": f"Missing required fields: {', '.join(missing_fields)}"}), 400

    keypairs = load_or_create_keypairs()
    role = str(data["role"]).strip()
    if role not in ROLES:
        return jsonify({"error": f"Unknown role '{role}'"}), 400
    if role == "Manufacturer":
        return jsonify({"error": "Manufacturer creates orders. Use Shipper or Receiver to append shipment updates."}), 400

    status = str(data["status"]).strip().upper().replace(" ", "_")
    allowed_statuses = {
        "IN_TRANSIT": "Shipment picked up and is in transit",
        "DELIVERED": "Shipment received and delivery confirmed",
        "EXCEPTION": "Shipment exception recorded for investigation",
    }
    if status not in allowed_statuses:
        return jsonify({"error": f"Unsupported status '{status}'"}), 400

    order_id = str(data["order_id"]).strip()
    order_hash = str(data["order_hash"]).strip()
    receiver = RECEIVER_BY_SENDER[role]
    update_plaintext = json.dumps(
        {
            "event_type": "SHIPMENT_STATUS_UPDATE",
            "order_id": order_id,
            "referenced_order_hash": order_hash,
            "status": status,
            "status_label": allowed_statuses[status],
            "actor": role,
            "note": str(data.get("note", "")).strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    encrypted_payload = encrypt_text(update_plaintext, keypairs["fernet_key"])
    message = build_transaction_message(
        sender=role,
        receiver=receiver,
        encrypted_payload=encrypted_payload,
        order_id=order_id,
        status=status,
        order_hash=order_hash,
    )
    signature = sign_message(keypairs["roles"][role]["private_key"], message)

    try:
        transaction = blockchain.add_transaction(
            sender=role,
            receiver=receiver,
            encrypted_payload=encrypted_payload,
            order_id=order_id,
            status=status,
            signature=signature,
            order_hash=order_hash,
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400

    transaction["event_type"] = "SHIPMENT_STATUS_UPDATE"
    transaction["referenced_order_hash"] = order_hash
    return jsonify(
        {
            "message": f"{role} signed a new '{status}' audit-trail transaction for order {order_id}",
            "transaction": transaction,
        }
    ), 201


@app.post("/api/block/mine")
def api_mine_block():
    data = request.get_json(silent=True) or {}
    miner_address = str(data.get("miner_address") or data.get("role") or "SupplyChainAuditor")
    block = blockchain.mine_block(miner_address=miner_address)
    if block is None:
        return jsonify({"error": "No pending transactions available to mine"}), 400
    return jsonify({"message": f"Block #{block.index} mined", "block": block.to_dict()})


@app.post("/api/tamper")
def api_tamper():
    if not BLOCKCHAIN_FILE.exists() or BLOCKCHAIN_FILE.stat().st_size == 0:
        return jsonify({"error": "Blockchain file is empty"}), 400

    with BLOCKCHAIN_FILE.open("r", encoding="utf-8") as file:
        chain_data = json.load(file)

    candidate_blocks = [
        block for block in chain_data
        if int(block.get("index", 0)) > 0 and block.get("transactions")
    ]
    if not candidate_blocks:
        return jsonify({"error": "No mined transaction block is available to tamper with"}), 400

    block = random.choice(candidate_blocks)
    mutable_transactions = [
        tx for tx in block["transactions"]
        if tx.get("type") != "MINING_REWARD"
    ]
    if not mutable_transactions:
        return jsonify({"error": "No business transaction is available to tamper with"}), 400

    transaction = random.choice(mutable_transactions)
    if "status" in transaction:
        transaction["status"] = "FRAUDULENTLY_MODIFIED"
    else:
        transaction["encrypted_payload"] = str(transaction.get("encrypted_payload", "")) + "::TAMPERED"

    with BLOCKCHAIN_FILE.open("w", encoding="utf-8") as file:
        json.dump(chain_data, file, indent=2)

    blockchain.load_chain()
    return jsonify(
        {
            "message": "A malicious storage-layer edit was written directly to blockchain.json",
            "modified_block_index": block["index"],
        }
    )


@app.get("/api/verify")
def api_verify():
    return jsonify(blockchain.is_chain_valid())


@app.post("/api/chain/resolve")
def api_resolve_chain():
    result = blockchain.resolve_tampering()
    validation = blockchain.is_chain_valid()
    return jsonify({**result, "validation": validation})


@app.post("/api/decrypt")
def api_decrypt():
    data = request.get_json(silent=True) or {}
    ciphertext = str(data.get("ciphertext", "")).strip()
    key = str(data.get("key", "")).strip()
    if not ciphertext or not key:
        return jsonify({"error": "Both ciphertext and key are required"}), 400

    try:
        plaintext = decrypt_text(ciphertext, key)
        parsed_plaintext: Dict[str, Any] | str = json.loads(plaintext)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"plaintext": parsed_plaintext})


def load_or_create_keypairs() -> Dict[str, Any]:
    KEYPAIRS_FILE.parent.mkdir(parents=True, exist_ok=True)
    if KEYPAIRS_FILE.exists() and KEYPAIRS_FILE.stat().st_size > 0:
        try:
            with KEYPAIRS_FILE.open("r", encoding="utf-8") as file:
                existing = json.load(file)
            if _keypairs_complete(existing):
                return existing
        except (json.JSONDecodeError, OSError, TypeError):
            pass

    keypairs = {
        "fernet_key": generate_fernet_key(),
        "roles": {role: generate_rsa_key_pair() for role in ROLES},
    }
    with KEYPAIRS_FILE.open("w", encoding="utf-8") as file:
        json.dump(keypairs, file, indent=2)
    return keypairs


def _keypairs_complete(value: Dict[str, Any]) -> bool:
    if not isinstance(value, dict) or not value.get("fernet_key"):
        return False
    roles = value.get("roles")
    if not isinstance(roles, dict):
        return False
    return all(
        role in roles
        and roles[role].get("private_key")
        and roles[role].get("public_key")
        for role in ROLES
    )


if __name__ == "__main__":
    load_or_create_keypairs()
    blockchain.create_genesis_block()
    app.run(host="127.0.0.1", port=5000, debug=True)
