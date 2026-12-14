import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'

export function useWebSocket(enabled: boolean) {
  const client = useQueryClient(),
    [online, setOnline] = useState(false)
  useEffect(() => {
    if (!enabled) {
      setOnline(false)
      return
    }
    let halted = false,
      socket: WebSocket | undefined,
      timer = 0,
      flush = 0,
      n = 0
    const invalidate = () => {
      if (!flush)
        flush = window.setTimeout(() => {
          flush = 0
          void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'session' })
        }, 360)
    }
    function connect() {
      if (halted) return
      socket = new WebSocket(
        `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws/alerts`,
      )
      socket.onmessage = (e) => {
        try {
          const msg = JSON.parse(e.data)
          if (typeof msg.type === 'string') {
            setOnline(true)
            n = 0
            invalidate()
          }
        } catch {
          socket?.close()
        }
      }
      socket.onclose = (e) => {
        if (halted) return
        setOnline(false)
        if (e.code === 1008) void client.invalidateQueries({ queryKey: ['session'] })
        timer = window.setTimeout(connect, Math.min(30000, 1000 * 2 ** n++) + Math.random() * 500)
      }
    }
    connect()
    return () => {
      halted = true
      socket?.close()
      clearTimeout(timer)
      clearTimeout(flush)
    }
  }, [enabled, client])
  return online
}
