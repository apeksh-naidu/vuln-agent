import { useEffect, useState } from 'react'
import type { HistoryEntry } from '../types'
import { apiUrl } from '../utils/api'

export function History() {
  const [history, setHistory] = useState<HistoryEntry[]>([])

  useEffect(() => {
    fetch(apiUrl('/api/history'))
      .then(r => r.json())
      .then(setHistory)
      .catch(() => {})
  }, [])

  if (!history.length) return null

  return (
    <div className="history-section">
      <div className="history-title">RECENT ANALYSES</div>
      <div className="history-list">
        {history.map(h => (
          <div className="history-item" key={h.run_id}>
            <span className="history-id">{h.run_id.substring(0, 8)}</span>
            <span>{h.vulnerabilities_count} vulns</span>
            <span className={`badge badge-${h.validation_status === 'passed' ? 'passed' : h.validation_status === 'failed' ? 'failed' : 'unknown'}`}>
              {h.validation_status}
            </span>
            <div className="history-spacer" />
            <span className="history-ts">
              {new Date(h.timestamp).toLocaleString()}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
