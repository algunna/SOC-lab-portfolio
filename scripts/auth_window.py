"""Shared consecutive authentication failure window for offline SOC detectors.

Callers supply validated, time-ordered events and choose their identity scope.
No logging, authentication attempts, or source identity attestation.
"""
from collections import defaultdict, deque
from datetime import timedelta


class FailureWindow:
    def __init__(self, threshold=5, window_seconds=300):
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.failures = defaultdict(deque)

    def observe(self, key, now, failed, evidence):
        """Return (kind, failure evidence) or None; a success always resets."""
        q = self.failures[key]
        while q and now - q[0][0] > self.window:
            q.popleft()
        if q and now < q[-1][0]:
            raise ValueError("authentication events must be time ordered")
        if failed:
            q.append((now, evidence))
            if len(q) == self.threshold:
                return "burst", [item[1] for item in q]
        else:
            result = ("success", [item[1] for item in q]) if len(q) >= self.threshold else None
            q.clear()
            return result
        return None
