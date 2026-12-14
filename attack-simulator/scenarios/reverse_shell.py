# Metadata only. There is no socket, descriptor redirection or executable here.
ROWS = [
    {"event_type": "socket"},
    {"event_type": "dup2", "arg": 1},
    {"event_type": "execve", "path": "/bin/sh"},
]
