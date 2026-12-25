"""Deterministic workload model for ADR 0003. No networking or dependencies."""

from collections import deque
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Flow:
    session: int
    sid: int
    last: int = 0
    packets: int = 1
    size: int = 2
    reply: bool = False
    connected_v2: bool = True
    busy: bool = False

    def eligible(self, now, idle):
        return (self.connected_v2 and not self.busy and not self.reply
                and 1 <= self.packets <= 3 and self.size <= 4096
                and now - self.last >= idle)


def population(n=240, **kwargs):
    return [Flow(i // 15, i % 15 + 1, **kwargs) for i in range(n)]


class Replay:
    """No natural departures. Each issued request seals immediately in this model."""

    def __init__(self, flows, capacity=256, percent=90, idle=60, delay=1):
        self.initial = set(flows)
        self.live = self.initial.copy()
        self.rejections = deque([0, 0], maxlen=2)
        self.closed = set()
        self.releases = {}
        self.issued = deque()
        self.tcp = 0
        self.capacity = capacity
        self.high = (capacity * percent + 99) // 100
        self.idle = idle
        self.delay = delay

    def used(self):
        return len(self.live) + len(self.releases) + self.tcp

    def arrivals(self, count):
        # Fresh sessions of at most 16 SYNs each. Hold successes until the end.
        accepted = min(count, self.capacity - self.used())
        self.tcp += accepted
        self.rejections.append(min(4, count - accepted))

    def tick(self, now, policy="pressure"):
        self.releases = {f: t for f, t in self.releases.items() if t > now}
        while self.issued and self.issued[0] <= now - 60:
            self.issued.popleft()
        pending = len(self.releases)
        limit = max(0, min(4 - pending, self.used() - self.high + 1 - pending,
                           32 - len(self.issued)))
        if policy == "demand":
            previous, current = self.rejections
            target = current if previous and self.capacity >= 16 else 0
            free = self.capacity - self.used()
            limit = max(0, min(target - free - pending, 32 - len(self.issued)))
        if policy in ("demand", "pressure"):
            sessions = {f.session for f in self.releases}
            chosen = []
            for flow in sorted(self.live, key=lambda f: (f.last, f.session, f.sid)):
                if len(chosen) == limit:
                    break
                if flow.session not in sessions and flow.eligible(now, self.idle):
                    chosen.append(flow)
                    sessions.add(flow.session)
        elif policy == "ttl":
            chosen = [f for f in self.live if now - f.last >= self.idle]
        elif policy == "off":
            chosen = []
        else:
            raise ValueError(policy)
        for flow in chosen:
            self.live.remove(flow)
            self.closed.add(flow)
            self.releases[flow] = now + self.delay
            self.issued.append(now)


def run(flows, at=90, policy="pressure", **kwargs):
    replay = Replay(flows, **kwargs)
    for t in range(1, at + 1):
        replay.tick(t, policy)
    replay.arrivals(32)
    return replay


def main():
    flow = Flow(0, 1)
    assert not flow.eligible(59, 60)
    assert replace(flow, packets=3, size=4096).eligible(60, 60)
    assert replace(flow, size=0).eligible(60, 60)
    for changes in (dict(packets=0), dict(packets=4), dict(size=4097),
                    dict(reply=True), dict(connected_v2=False), dict(busy=True)):
        assert not replace(flow, **changes).eligible(90, 60)

    cases = [
        ("baseline", run(population(), policy="off"), 0, 16),
        ("expanded", run(population(), policy="off", capacity=272), 0, 32),
        ("ttl60", run(population(), policy="ttl"), 240, 32),
        ("pressure85", run(population(), percent=85), 23, 32),
        ("pressure90", run(population()), 10, 26),
        ("pressure95", run(population(), percent=95), 0, 16),
        ("idle120", run(population(), idle=120), 0, 16),
        ("young", run(population(), at=30), 0, 16),
        ("replied", run(population(reply=True), at=150), 0, 16),
        ("low", run(population(64)), 0, 32),
        ("stalled", run(population(), delay=300), 4, 16),
    ]
    print("case          closed  pending  accepted  lost_if_all_return")
    for name, trial, closed, accepted in cases:
        assert (len(trial.closed), trial.tcp) == (closed, accepted), name
        missed = len(trial.closed & trial.initial)
        print(f"{name:12} {closed:7} {len(trial.releases):8} {accepted:9} {missed:19}")

    # Follow the first 32 attempts with 0 or 8 new attempts per second.
    print("next_per_s  policy     closed  pending  accepted  attempted")
    for rate in (0, 8):
        for policy in ("off", "pressure", "demand"):
            trial = run(population(), policy=policy)
            for t in range(91, 122):
                trial.tick(t, policy)
                trial.arrivals(rate)
                assert len(trial.releases) <= 4 and len(trial.issued) <= 32
                if t == 119 and policy == "pressure":
                    assert len(trial.closed) == 32
            print(f"{rate:10}  {policy:10} {len(trial.closed):6} {len(trial.releases):8}"
                  f" {trial.tcp:9} {32 + 31 * rate:10}")
            if rate == 0:
                assert len(trial.closed) == (36 if policy == "pressure" else 0)
            elif policy == "demand":
                assert len(trial.closed) == 32 and trial.tcp == 48

    # A lull resets the consecutive rejection condition. A stalled FIN still
    # consumes capacity. One eligible session can only have one pending request.
    for flows, expected in ((population(), 4),
                            (population()[:15] + population(busy=True)[15:], 1),
                            (population(reply=True), 0)):
        trial = run(flows, policy="demand", delay=300)
        for t in range(91, 100):
            trial.tick(t, "demand")
            if t <= 93:
                assert not trial.closed
            trial.arrivals(0 if t == 91 else 8)
        assert len(trial.releases) == expected and trial.tcp == 16

    # Two consecutive rejected windows, but capacity recovered before selection.
    trial = run(population(), policy="demand")
    trial.tick(91, "demand")
    trial.arrivals(8)
    trial.tcp -= 4
    trial.tick(92, "demand")
    assert not trial.closed

    # A single 32-SYN burst split 24/8 across a bucket boundary.
    trial = Replay(population())
    trial.arrivals(24)
    trial.tick(91, "demand")
    trial.arrivals(8)
    trial.tick(92, "demand")
    trial.arrivals(0)
    trial.tick(93, "demand")
    assert len(trial.closed) == 4 and trial.tcp == 16
    print("split_burst: closed=4 accepted=16")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
