"""Behavioral response analysis."""

from __future__ import annotations

from statistics import mean, pstdev

from fettywaf.models.http import ResponseSnapshot


class BehavioralAnalyzer:
    """Inspect timing, status, and redirect behavior for anomalies."""

    def analyze(self, snapshots: list[ResponseSnapshot]) -> list[str]:
        """Return human-readable behavioral anomalies."""

        anomalies: list[str] = []
        if not snapshots:
            return anomalies

        statuses = [snapshot.status_code for snapshot in snapshots]
        if len(set(statuses)) > 1:
            anomalies.append(f"Differential status behavior observed: {sorted(set(statuses))}")

        protected_statuses = {403, 406, 409, 418, 429, 503}
        blocked = [status for status in statuses if status in protected_statuses]
        if blocked:
            anomalies.append(f"Protection-oriented status codes observed: {sorted(set(blocked))}")

        elapsed = [snapshot.elapsed_ms for snapshot in snapshots if snapshot.elapsed_ms > 0]
        if len(elapsed) >= 2 and mean(elapsed) > 0:
            jitter = pstdev(elapsed)
            if jitter > max(250.0, mean(elapsed) * 0.65):
                anomalies.append("High response timing variance suggests challenge or bot scoring flow.")

        redirect_lengths = [len(snapshot.redirect_chain) for snapshot in snapshots]
        if any(length >= 3 for length in redirect_lengths):
            anomalies.append("Long redirect chain observed; possible challenge or regional routing flow.")
        if len(set(tuple(snapshot.redirect_chain) for snapshot in snapshots)) > 1:
            anomalies.append("Redirect behavior varied across samples.")

        return anomalies

