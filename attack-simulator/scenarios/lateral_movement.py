# A countable sequence of distinct, invented service identifiers in TEST-NET.
ROWS = [
    {"event_type": "connect", "remote": "192.0.2.8", "port": k, "protocol": "tcp"}
    for k in range(49000, 49008)
]
