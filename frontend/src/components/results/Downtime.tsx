import type { CostAnalysisResult } from '../../types'
import { usd } from '../../utils/format'

interface Props { cost: CostAnalysisResult }

export function Downtime({ cost }: Props) {
  const perVuln = cost.per_vulnerability ?? []

  if (!perVuln.length) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No downtime data available.</p>

  const totalHours = perVuln.reduce((s, v) => s + (v.production_impact?.estimated_downtime_hours ?? 0), 0)
  const totalCost  = perVuln.reduce((s, v) => s + (v.production_impact?.total_downtime_cost_usd ?? 0), 0)

  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>Vulnerability</th>
          <th>Hours</th>
          <th>$/hr</th>
          <th>Total</th>
        </tr>
      </thead>
      <tbody>
        {perVuln.map((v, i) => (
          <tr key={i}>
            <td>{v.title ?? v.vuln_id ?? '—'}</td>
            <td>{v.production_impact?.estimated_downtime_hours?.toFixed(1) ?? '—'}</td>
            <td>{usd(v.production_impact?.downtime_cost_per_hour_usd)}</td>
            <td><strong>{usd(v.production_impact?.total_downtime_cost_usd)}</strong></td>
          </tr>
        ))}
        <tr style={{ borderTop: '1.5px solid var(--border)', fontWeight: 700 }}>
          <td>Total</td>
          <td>{totalHours.toFixed(1)}</td>
          <td>—</td>
          <td>{usd(totalCost)}</td>
        </tr>
      </tbody>
    </table>
  )
}
