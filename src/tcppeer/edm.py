"""Bounded endpoint-dependent TCP mapping detection and port prediction."""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median


PROBE_PORT_OFFSETS = (100, 101, 102)
MAX_PORT_GUESSES = 32


@dataclass(frozen=True)
class EdmPrediction:
    samples: tuple[int, ...]
    predicted_port: int
    guesses: tuple[int, ...]
    step: int = 1
    predictable: bool = True


def predict_ports(samples: list[int] | tuple[int, ...]) -> EdmPrediction | None:
    """Detect predictable endpoint-dependent mapping deltas and return bounded port guesses."""
    # Deduplicate consecutive/repeated mapped ports (e.g. two local ports colliding on 5001)
    # so a single delta == 0 never causes a clean sequential EDM NAT to be rejected.
    deduped: list[int] = []
    for value in samples:
        port = int(value)
        if 0 < port <= 65535 and port not in deduped:
            deduped.append(port)
    ports = tuple(deduped)
    if len(ports) < 3 or len(set(ports)) == 1:
        return None
    deltas = tuple(right - left for left, right in zip(ports, ports[1:]))
    if (not deltas or any(delta == 0 or abs(delta) > 256 for delta in deltas)) and len(ports) >= 4:
        # Ignore isolated outlier port(s) (e.g. a single random port in an
        # otherwise tight sequential ADM/EDM pool like [63270..63289, 64645]).
        ordered = sorted(ports)
        best_cluster: list[int] = []
        current: list[int] = [ordered[0]]
        for port in ordered[1:]:
            if port - current[-1] <= 256:
                current.append(port)
            else:
                if len(current) > len(best_cluster):
                    best_cluster = current
                current = [port]
        if len(current) > len(best_cluster):
            best_cluster = current
        if len(best_cluster) >= 4:
            ports = tuple(best_cluster)
            deltas = tuple(right - left for left, right in zip(ports, ports[1:]))
    if not deltas or any(delta == 0 or abs(delta) > 256 for delta in deltas):
        return None
    if any((delta > 0) != (deltas[0] > 0) for delta in deltas):
        return None
    step = int(median(deltas))
    if abs(step) > 32:
        return None
    inliers = [delta for delta in deltas if abs(delta - step) <= 2]
    if len(deltas) == 2:
        if abs(deltas[1] - deltas[0]) > 6:
            return None
        step = min(deltas, key=abs)
    elif len(inliers) < (len(deltas) // 2 + 1):
        return None
    predicted = ports[-1] + step
    if not (1 <= predicted <= 65535):
        return None
    direction = 1 if step > 0 else -1
    guesses: list[int] = []
    # Tier by offset magnitude across all observed ports (try +1 on every
    # port first, and only move to +2 after all +1 candidates are exhausted).
    # Do NOT exclude seen_ports here: a peer talking to a new remote IP can
    # land on a port that previously appeared in another local-port slot of
    # the pool; callers filter out only the exact remote.port already probed.
    for distance in range(1, 33):
        signed_offset = direction * distance
        for base_port in reversed(ports):
            candidate = base_port + signed_offset
            if 1 <= candidate <= 65535 and candidate not in guesses:
                guesses.append(candidate)
                if len(guesses) == MAX_PORT_GUESSES:
                    return EdmPrediction(
                        samples=ports,
                        predicted_port=guesses[0],
                        guesses=tuple(guesses),
                        step=step,
                        predictable=True,
                    )
    # Fallback fill if fewer than MAX_PORT_GUESSES candidates existed.
    for distance in range(1, 33):
        candidate = ports[-1] + direction * distance
        if 1 <= candidate <= 65535 and candidate not in guesses:
            guesses.append(candidate)
            if len(guesses) == MAX_PORT_GUESSES:
                break
    return EdmPrediction(
        samples=ports,
        predicted_port=guesses[0] if guesses else predicted,
        guesses=tuple(guesses),
        step=step,
        predictable=True,
    )


def parse_port_guesses(value: str | None) -> tuple[int, ...]:
    """Parse a comma-separated Port-Guesses header into bounded valid ports."""
    if not value:
        return ()
    guesses: list[int] = []
    for item in value.split(","):
        try:
            port = int(item.strip())
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in guesses:
            guesses.append(port)
        if len(guesses) == MAX_PORT_GUESSES:
            break
    return tuple(guesses)


def classify_endpoint_mapping(
    public_ports_for_same_local: list[int] | tuple[int, ...],
    pool: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
) -> str:
    """True EIM vs EDM test using the SAME local port against 2+ remote ports.

    - Same public port across different remote destinations -> EIM (even if local != public).
    - Different public ports across different remote destinations -> EDM-PREDICTABLE or EDM-UNPREDICTABLE.
    - Fewer than 2 samples -> falls back to classify_mapping(pool).
    """
    ports = [int(p) for p in public_ports_for_same_local if 1 <= int(p) <= 65535]
    if len(ports) >= 2:
        if len(set(ports)) == 1:
            return "EIM"
        pool_samples = sorted(pub for _loc, pub in pool if 1 <= pub <= 65535)
        if predict_ports(pool_samples or ports) is not None:
            return "EDM-PREDICTABLE"
        return "EDM-UNPREDICTABLE"
    return classify_mapping(pool)


def classify_mapping(pool: list[tuple[int, int]] | tuple[tuple[int, int], ...]) -> str:
    """Classify a single-destination (local_port, public_port) pool honestly.

    Without probing two remote destinations from the SAME local port, a pool
    with randomized local->public ports cannot distinguish EIM (with port
    rewriting) from random EDM, so it reports EIM-OR-RANDOM instead of falsely
    labeling an EIM router as EDM.
    """
    valid = [(int(loc), int(pub)) for loc, pub in pool if 1 <= int(loc) <= 65535 and 1 <= int(pub) <= 65535]
    if len(valid) < 2:
        return "UNKNOWN"
    preserved = sum(1 for loc, pub in valid if loc == pub)
    if preserved >= (len(valid) // 2 + 1):
        return "EIM"
    samples = sorted(pub for _loc, pub in valid)
    return "EDM-PREDICTABLE" if predict_ports(samples) is not None else "EIM-OR-RANDOM"


def format_port_guesses(values: tuple[int, ...] | list[int]) -> str:
    """Format valid port guesses as a comma-separated header value."""
    return ",".join(str(port) for port in parse_port_guesses(",".join(map(str, values))))

