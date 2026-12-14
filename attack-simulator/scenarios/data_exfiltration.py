# A public IP classification is required. No packets are sent to this identifier.
ROWS = [
    {"event_type": "read", "path": "/etc/kubernetes/pki/fixture"},
    {"event_type": "connect", "remote": "1.1.1.1", "port": 443},
]
