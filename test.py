import threading
import time
import uuid
from typing import Dict, Set

class Wallet:
    def __init__(self):
        self.balance = 1000
        self.lock = threading.Lock()

class RedisLock:
    _locks: Set[str] = set()
    _lock = threading.Lock()

    @classmethod
    def acquire(cls, key: str) -> bool:
        with cls._lock:
            if key in cls._locks:
                return False
            cls._locks.add(key)
            return True

    @classmethod
    def release(cls, key: str):
        with cls._lock:
            cls._locks.discard(key)

class LedgerRepository:
    def __init__(self):
        self.entries = set()

    def exists(self, txn_id: str) -> bool:
        return txn_id in self.entries

    def save(self, txn_id: str):
        # simulate slow DB
        time.sleep(0.05)
        self.entries.add(txn_id)

class KafkaOffsetTracker:
    def commit(self, partition: int, offset: int):
        print(f"[Kafka] committed {partition}:{offset}")

class SettlementService:
    def __init__(self, wallet: Wallet):
        self.wallet = wallet
        self.ledger = LedgerRepository()
        self.offsets = KafkaOffsetTracker()

    def process(self, txn_id: str, amount: int, partition: int, offset: int):
        lock_key = f"txn:{txn_id}"

        if not RedisLock.acquire(lock_key):
            print("Duplicate processing blocked by Redis")
            return

        try:
            # Idempotency check (BUG: race still possible)
            if self.ledger.exists(txn_id):
                print("Transaction already processed")
                return

            # Wallet update
            with self.wallet.lock:
                if self.wallet.balance < amount:
                    raise RuntimeError("Insufficient funds")

                current = self.wallet.balance
                time.sleep(0.02)  # simulate processing delay
                self.wallet.balance = current - amount

            # Ledger save
            self.ledger.save(txn_id)

            # BUG: Kafka offset committed even if ledger save fails
            self.offsets.commit(partition, offset)

        finally:
            RedisLock.release(lock_key)

def simulate():
    wallet = Wallet()
    service = SettlementService(wallet)
    txn_id = str(uuid.uuid4())

    def worker():
        service.process(txn_id, 300, 0, 123)

    threads = [threading.Thread(target=worker) for _ in range(5)]

    for t in threads:
        t.start()
    for t in threads:
        t.join()

    print("Final balance:", wallet.balance)
    print("Ledger entries:", len(service.ledger.entries))

if __name__ == "__main__":
    simulate()
