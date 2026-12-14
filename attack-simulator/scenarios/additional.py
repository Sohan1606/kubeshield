ROWS = {
    "api-exec": [{"event_type": "execve", "path": "/fixture/kubectl", "verb": "exec"}],
    "process-trace": [{"event_type": "ptrace"}],
    "remote-service": [{"event_type": "connect", "port": 22, "remote": "192.0.2.18"}],
    "dns-fanout": [{"event_type": "dns", "dns": f"{i}.test.example"} for i in range(12)],
}
