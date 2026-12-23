"""Bounded, session-bound, one-time server-side confirmation for immutable plans."""
import secrets
import hmac
import time
from threading import Lock

class PendingPlans:
    def __init__(self, ttl=120, limit=8, clock=time.monotonic):
        self.ttl=ttl; self.limit=limit; self.clock=clock
        self.plans={}; self.lock=Lock()

    def _prune(self,now):
        self.plans={k:v for k,v in self.plans.items() if v[0]>now}

    def discard(self,session_id):
        with self.lock: self.plans.pop(session_id,None)

    def put(self,session_id,plan):
        with self.lock:
            now=self.clock(); self._prune(now); self.plans.pop(session_id,None)
            if len(self.plans)>=self.limit: self.plans.pop(next(iter(self.plans)))
            token=secrets.token_urlsafe(32)
            self.plans[session_id]=(now+self.ttl,token,plan)
            return token

    def take(self,session_id,token):
        if not isinstance(token,str) or not token.isascii() or len(token)>128: return None
        with self.lock:
            self._prune(self.clock()); entry=self.plans.get(session_id)
            if entry is None or not hmac.compare_digest(token,entry[1]): return None
            del self.plans[session_id]
            return entry[2]
