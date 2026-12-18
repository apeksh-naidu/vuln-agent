import type { CostAnalysisResult } from '../../types'
import { usd } from '../../utils/format'

interface Props { cost: CostAnalysisResult }

export function PatchBenefit({ cost }: Props) {
  const perVuln = cost.per_vulnerability ?? []

  if (!perVuln.length) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No patch benefit data available.</p>

  const totalSavings = cost.aggregate?.total_early_patch_savings_usd
    ?? perVuln.reduce((s, v) => s + (v.early_patch_benefit?.cost_savings_usd ?? 0), 0)

  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>Vulnerability</th>
          <th>Risk Reduction</th>
          <th>Savings</th>
          <th>Patch Window</th>
        </tr>
      </thead>
      <tbody>
        {perVuln.map((v, i) => (
          <tr key={i}>
            <td>{v.title ?? v.vuln_id ?? '—'}</td>
            <td>
              {v.early_patch_benefit?.risk_reduction_percent != null
                ? `${v.early_patch_benefit.risk_reduction_percent.toFixed(0)}%`
                : '—'}
            </td>
            <td>{usd(v.early_patch_benefit?.cost_savings_usd)}</td>
            <td>{v.early_patch_benefit?.recommended_patch_window ?? '—'}</td>
          </tr>
        ))}
        <tr style={{ borderTop: '1.5px solid var(--border)', fontWeight: 700 }}>
          <td>Total Savings</td>
          <td>—</td>
          <td>{usd(totalSavings)}</td>
          <td>—</td>
        </tr>
      </tbody>
    </table>
  )
}
