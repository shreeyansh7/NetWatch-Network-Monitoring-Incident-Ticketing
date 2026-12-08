"""Incident rules only. No I/O here, so the logic is easy to test and tune."""
from dataclasses import dataclass, field


@dataclass
class TargetState:
    fails: int = 0
    slows: int = 0
    open_down: bool = False
    open_slow: bool = False


@dataclass
class IncidentEngine:
    fail_threshold: int = 3      # consecutive failed checks -> DOWN (high)
    slow_ms: float = 500.0       # latency above this counts as slow
    slow_threshold: int = 3      # consecutive slow checks -> DEGRADED (medium)
    state: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.fail_threshold < 1:
            raise ValueError("fail_threshold must be >= 1")
        if self.slow_threshold < 1:
            raise ValueError("slow_threshold must be >= 1")
        if self.slow_ms <= 0:
            raise ValueError("slow_ms must be > 0")

    def restore_open(self, name: str, itype: str) -> None:
        """Seed in-memory state from an unresolved incident loaded from storage."""
        st = self.state.setdefault(name, TargetState())
        if itype == "down":
            st.open_down = True
            st.fails = self.fail_threshold
        elif itype == "degraded":
            st.open_slow = True
            st.slows = self.slow_threshold

    def process(self, name, up, latency_ms):
        """Return a list of actions: ('open', type, severity) or ('close', type)."""
        st = self.state.setdefault(name, TargetState())
        actions = []
        if not up:
            st.fails += 1
            st.slows = 0
            if st.open_slow:
                st.open_slow = False
                actions.append(("close", "degraded"))
            if st.fails >= self.fail_threshold and not st.open_down:
                st.open_down = True
                actions.append(("open", "down", "high"))
            return actions
        st.fails = 0
        if st.open_down:
            st.open_down = False
            actions.append(("close", "down"))
        if latency_ms is not None and latency_ms > self.slow_ms:
            st.slows += 1
            if st.slows >= self.slow_threshold and not st.open_slow:
                st.open_slow = True
                actions.append(("open", "degraded", "medium"))
        else:
            st.slows = 0
            if st.open_slow:
                st.open_slow = False
                actions.append(("close", "degraded"))
        return actions
