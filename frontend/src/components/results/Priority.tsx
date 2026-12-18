import type { AnalysisResult } from '../../types'

interface Props { analysis: AnalysisResult }

const RISK_COLORS: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
}

export function Priority({ analysis }: Props) {
  const rankings = analysis.priority_ranking ?? []

  if (!rankings.length) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No priority ranking available.</p>

  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>#</th>
          <th>Vulnerability</th>
          <th>Risk</th>
          <th>Urgency</th>
        </tr>
      </thead>
      <tbody>
        {rankings.map((r, i) => (
          <tr key={i}>
            <td><strong>{r.rank}</strong></td>
            <td>{r.title ?? r.vuln_id ?? '—'}</td>
            <td>
              <span className={`badge ${RISK_COLORS[r.risk_level?.toLowerCase()] ?? 'badge-unknown'}`}>
                {r.risk_level?.toUpperCase()}
              </span>
            </td>
            <td style={{ color: 'var(--text-secondary)' }}>{r.urgency}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
