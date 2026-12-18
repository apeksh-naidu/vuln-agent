import { useEffect, useRef } from 'react'
import type { LogEntry } from '../types'

interface ActivityLogProps {
  logs: LogEntry[]
}

export function ActivityLog({ logs }: ActivityLogProps) {
  const bodyRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (bodyRef.current) {
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight
    }
  }, [logs])

  return (
    <div className="log-section">
      <div className="log-header">Activity Log</div>
      <div className="log-body" ref={bodyRef}>
        {logs.map((entry, i) => (
          <div className="log-entry" key={i}>
            <span className="log-time">{entry.time}</span>
            <span className={`log-msg ${entry.type}`}>{entry.message}</span>
          </div>
        ))}
        {logs.length === 0 && (
          <div className="log-entry">
            <span className="log-time">--:--:--</span>
            <span className="log-msg info">Waiting for analysis to start…</span>
          </div>
        )}
      </div>
    </div>
  )
}
