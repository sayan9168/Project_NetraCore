import json
import logging
import os
import hashlib
from datetime import datetime, timezone

class ImmutableAuditLogger:
    def __init__(self, log_dir: str = "logs/audit"):
        os.makedirs(log_dir, exist_ok=True)
        self.log_file = os.path.join(log_dir, f"audit_{datetime.now(timezone.utc).strftime('%Y%m%d')}.jsonl")
        self.logger = logging.getLogger("netra.audit")
        # ADVANCED: resume the hash chain across process restarts so the
        # JSONL file never breaks linkage when the service redeploys.
        self._last_hash = self._load_tail_hash()

    def _load_tail_hash(self) -> str:
        """Read the last record's current_hash from today's file (if any)."""
        try:
            if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > 0:
                with open(self.log_file, "rb") as f:
                    tail_bytes = f.read()
                for line in reversed(tail_bytes.split(b"\n")):
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line.decode("utf-8", errors="ignore"))
                    tail = entry.get("current_hash")
                    if tail:
                        return tail
        except Exception:
            pass  # Corrupt tail — fall back to GENESIS and let verify_chain flag it
        return "GENESIS"
        
    def record(self, actor: str, action: str, resource_id: str, details: dict, status: str = "SUCCESS"):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "resource_id": resource_id,
            "status": status,
            "details": details,
            "prev_hash": self._last_hash
        }
        
        # Chain of Custody Hash
        entry_str = json.dumps(entry, sort_keys=True)
        current_hash = hashlib.sha256(entry_str.encode()).hexdigest()
        entry["current_hash"] = current_hash
        
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")
            
        self._last_hash = current_hash
        self.logger.info(f"AUDIT | {action} | {resource_id} | {status}")

    def verify_chain(self, log_file: str = None) -> dict:
        """
        Advanced: mathematically verify the JSONL audit chain.
        Recomputes each entry's hash and checks prev_hash linkage.
        Returns {"status": "INTACT"|"TAMPERED", "records": n, "broken_at": idx|None}
        """
        path = log_file or self.log_file
        if not os.path.exists(path):
            return {"status": "INTACT", "records": 0, "broken_at": None, "file": path}

        prev_hash = "GENESIS"
        records = 0
        with open(path, "r") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return {"status": "TAMPERED", "records": records,
                            "broken_at": idx, "file": path,
                            "reason": "unparseable_record"}

                claimed_prev = entry.get("prev_hash")
                claimed_curr = entry.get("current_hash")
                if claimed_prev != prev_hash:
                    return {"status": "TAMPERED", "records": records,
                            "broken_at": idx, "file": path,
                            "reason": "prev_hash_link_broken"}

                # Recompute hash over the entry WITHOUT current_hash
                probe = {k: v for k, v in entry.items() if k != "current_hash"}
                recomputed = hashlib.sha256(
                    json.dumps(probe, sort_keys=True).encode()
                ).hexdigest()
                if recomputed != claimed_curr:
                    return {"status": "TAMPERED", "records": records,
                            "broken_at": idx, "file": path,
                            "reason": "hash_mismatch"}

                prev_hash = claimed_curr
                records += 1

        return {"status": "INTACT", "records": records,
                "broken_at": None, "file": path}
