import { useState, useRef, useCallback } from 'react'
import { createPortal } from 'react-dom'
import type { CostAnalysisResult, PerVulnCost } from '../../types'
import { usd } from '../../utils/format'

interface Props { cost: CostAnalysisResult }

function BreakdownPanel({ v }: { v: PerVulnCost }) {
  const b = v.calculation_breakdown
  const br = v.breach_risk
  if (!b && !br) return <p style={{ color: 'var(--text-muted)', fontSize: 11 }}>No breakdown available.</p>

  return (
    <div style={{ fontSize: 11, lineHeight: 1.7 }}>
      {/* Formula rows */}
      {b?.downtime_formula && (
        <div className="breakdown-row">
          <span className="breakdown-label">⏱ Downtime cost</span>
          <span className="breakdown-formula">{b.downtime_formula}</span>
        </div>
      )}
      {b?.breach_formula && (
        <div className="breakdown-row">
          <span className="breakdown-label">🔓 Breach risk</span>
          <span className="breakdown-formula">{b.breach_formula}</span>
        </div>
      )}
      {br && (
        <>
          <div className="breakdown-row">
            <span className="breakdown-label">  Exploit prob. (30d)</span>
            <span className="breakdown-formula">{((br.probability_if_unpatched_30d ?? 0) * 100).toFixed(0)}%</span>
          </div>
          {br.regulatory_fine_risk_usd > 0 && (
            <div className="breakdown-row">
              <span className="breakdown-label">  Regulatory fines</span>
              <span className="breakdown-formula">{usd(br.regulatory_fine_risk_usd)}</span>
            </div>
          )}
          {br.reputation_damage_estimate_usd > 0 && (
            <div className="breakdown-row">
              <span className="breakdown-label">  Reputation damage</span>
              <span className="breakdown-formula">{usd(br.reputation_damage_estimate_usd)}</span>
            </div>
          )}
        </>
      )}
      {b?.risk_exposure_formula && (
        <div className="breakdown-row">
          <span className="breakdown-label">📊 Total exposure</span>
          <span className="breakdown-formula">{b.risk_exposure_formula}</span>
        </div>
      )}
      {b?.patch_savings_formula && (
        <div className="breakdown-row">
          <span className="breakdown-label">💰 Patch savings</span>
          <span className="breakdown-formula">{b.patch_savings_formula}</span>
        </div>
      )}

      {/* Assumptions */}
      {b?.assumptions && b.assumptions.length > 0 && (
        <div style={{ marginTop: 8 }}>
          <div style={{ fontWeight: 600, color: 'var(--text-muted)', marginBottom: 3 }}>Assumptions</div>
          <ul style={{ margin: 0, paddingLeft: 16, color: 'var(--text-muted)' }}>
            {b.assumptions.map((a, i) => <li key={i}>{a}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

function CostTile({ label, value, color, lines }: { label: string; value: string; color: string; lines: string[] }) {
  const tileRef = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState<{ top: number; left: number; arrowLeft: number; bridgeTop: number; bridgeLeft: number; bridgeWidth: number } | null>(null)
  const hideTimer = useRef<ReturnType<typeof setTimeout>>()

  const show = useCallback(() => {
    clearTimeout(hideTimer.current)
    const el = tileRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const tooltipWidth = 460
    let left = rect.left + rect.width / 2 - tooltipWidth / 2
    const arrowIdeal = tooltipWidth / 2
    let arrowLeft = arrowIdeal
    // clamp to viewport
    if (left < 8) { arrowLeft = arrowIdeal + left - 8; left = 8 }
    if (left + tooltipWidth > window.innerWidth - 8) {
      const shift = left + tooltipWidth - (window.innerWidth - 8)
      arrowLeft = arrowIdeal + shift
      left = window.innerWidth - 8 - tooltipWidth
    }
    setPos({
      top: rect.bottom + 10,
      left,
      arrowLeft,
      bridgeTop: rect.bottom,
      bridgeLeft: rect.left,
      bridgeWidth: rect.width,
    })
  }, [])

  const hide = useCallback(() => {
    hideTimer.current = setTimeout(() => setPos(null), 300)
  }, [])

  const keepOpen = useCallback(() => { clearTimeout(hideTimer.current) }, [])

  return (
    <div className="cost-tile" ref={tileRef} onMouseEnter={show} onMouseLeave={hide}>
      <div className="cost-tile-value" style={{ color }}>{value}</div>
      <div className="cost-tile-label">{label}</div>
      <div className="cost-tile-hint">hover for breakdown</div>
      {pos && lines.length > 0 && createPortal(
        <>
          {/* Invisible bridge between tile and tooltip so mouse doesn't lose hover */}
          <div
            style={{
              position: 'fixed',
              top: pos.bridgeTop,
              left: pos.bridgeLeft,
              width: pos.bridgeWidth,
              height: 14,
              zIndex: 9998,
            }}
            onMouseEnter={keepOpen}
            onMouseLeave={hide}
          />
          <div
            className="cost-tile-tooltip"
            style={{ top: pos.top, left: pos.left }}
            onMouseEnter={keepOpen}
            onMouseLeave={hide}
          >
            <div className="cost-tile-tooltip-arrow" style={{ left: pos.arrowLeft }} />
            <div className="cost-tile-tooltip-inner">
              {lines.map((l, i) => (
                <div key={i} className={l.startsWith('─') ? 'tooltip-divider' : l.startsWith('=') ? 'tooltip-total' : 'tooltip-line'}>
                  {l.startsWith('─') ? null : l.startsWith('=') ? l.slice(2) : l}
                </div>
              ))}
            </div>
          </div>
        </>,
        document.body
      )}
    </div>
  )
}

function buildTileTooltips(agg: NonNullable<CostAnalysisResult['aggregate']>, perVuln: PerVulnCost[]) {
  const riskLines: string[] = []
  perVuln.forEach(v => {
    const exposure = v.breach_risk?.total_risk_exposure_usd ?? v.risk_assessment?.risk_exposure_usd ?? 0
    if (exposure > 0) {
      const name = v.title ?? v.vuln_id ?? 'Unknown'
      const formula = v.calculation_breakdown?.risk_exposure_formula
      riskLines.push(`${name}: ${usd(exposure)}`)
      if (formula) riskLines.push(`  ↳ ${formula}`)
    }
  })
  if (riskLines.length) {
    riskLines.push('─')
    riskLines.push(`= Total: ${usd(agg.total_risk_exposure_usd)}`)
  } else {
    riskLines.push('Sum of per-vulnerability risk exposure')
    riskLines.push(`= ${usd(agg.total_risk_exposure_usd)}`)
  }

  const downtimeLines: string[] = []
  perVuln.forEach(v => {
    const dt = v.production_impact
    if (dt && (dt.total_downtime_cost_usd ?? 0) > 0) {
      const name = v.title ?? v.vuln_id ?? 'Unknown'
      const formula = v.calculation_breakdown?.downtime_formula
      downtimeLines.push(`${name}:`)
      if (formula) {
        downtimeLines.push(`  ↳ ${formula}`)
      } else {
        downtimeLines.push(`  ↳ ${dt.estimated_downtime_hours?.toFixed(1) ?? '?'}h × ${usd(dt.downtime_cost_per_hour_usd)}/hr = ${usd(dt.total_downtime_cost_usd)}`)
      }
    }
  })
  if (downtimeLines.length) {
    downtimeLines.push('─')
    downtimeLines.push(`= Total: ${usd(agg.total_patching_downtime_cost_usd)}`)
  } else {
    downtimeLines.push('Sum of per-vulnerability downtime costs')
    downtimeLines.push(`= ${usd(agg.total_patching_downtime_cost_usd)}`)
  }

  const savingsLines: string[] = []
  perVuln.forEach(v => {
    const eb = v.early_patch_benefit
    if (eb && (eb.cost_savings_usd ?? 0) > 0) {
      const name = v.title ?? v.vuln_id ?? 'Unknown'
      const formula = v.calculation_breakdown?.patch_savings_formula
      savingsLines.push(`${name}:`)
      if (formula) {
        savingsLines.push(`  ↳ ${formula}`)
      } else {
        const riskExp = v.breach_risk?.total_risk_exposure_usd ?? v.risk_assessment?.risk_exposure_usd ?? 0
        const pct = eb.risk_reduction_percent ?? 0
        savingsLines.push(`  ↳ ${usd(riskExp)} risk × ${pct.toFixed(0)}% reduction = ${usd(eb.cost_savings_usd)}`)
      }
    }
  })
  if (savingsLines.length) {
    savingsLines.push('─')
    savingsLines.push(`= Total: ${usd(agg.total_early_patch_savings_usd)}`)
  } else {
    savingsLines.push('Sum of per-vulnerability early patch savings')
    savingsLines.push(`= ${usd(agg.total_early_patch_savings_usd)}`)
  }

  const netBenefit = agg.net_benefit_of_patching_usd
  const roiLines: string[] = []
  roiLines.push('ROI = (Net Benefit ÷ Downtime Cost) × 100')
  roiLines.push('')
  roiLines.push(`Net Benefit = Savings − Downtime Cost`)
  roiLines.push(`           = ${usd(agg.total_early_patch_savings_usd)} − ${usd(agg.total_patching_downtime_cost_usd)}`)
  roiLines.push(`           = ${usd(netBenefit)}`)
  roiLines.push('')
  roiLines.push(`ROI = ${usd(netBenefit)} ÷ ${usd(agg.total_patching_downtime_cost_usd)} × 100`)
  roiLines.push(`= ${(agg.roi_percentage ?? 0).toLocaleString('en-US', { maximumFractionDigits: 0 })}%`)
  roiLines.push('')
  roiLines.push('A high ROI means the cost of patching')
  roiLines.push('is tiny compared to the risk avoided.')

  return { riskLines, downtimeLines, savingsLines, roiLines }
}

export function DamageCost({ cost }: Props) {
  const [view, setView] = useState<'summary' | 'table' | 'breakdown'>('summary')
  const [breakdownIdx, setBreakdownIdx] = useState(0)
  const agg = cost.aggregate

  if (!agg) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No cost data available.</p>

  const perVuln = cost.per_vulnerability ?? []
  const tooltips = buildTileTooltips(agg, perVuln)

  const tiles = [
    { label: 'Total Risk Exposure', value: usd(agg.total_risk_exposure_usd), color: 'var(--col-damage)', lines: tooltips.riskLines },
    { label: 'Downtime Cost', value: usd(agg.total_patching_downtime_cost_usd), color: 'var(--col-downtime)', lines: tooltips.downtimeLines },
    { label: 'Early Patch Savings', value: usd(agg.total_early_patch_savings_usd), color: 'var(--success)', lines: tooltips.savingsLines },
    { label: 'Patching ROI', value: `${(agg.roi_percentage ?? 0).toFixed(0)}%`, color: 'var(--warning)', lines: tooltips.roiLines },
  ]

  return (
    <div>
      {/* Summary tiles — always on top */}
      <div className="cost-grid">
        {tiles.map(t => (
          <CostTile key={t.label} label={t.label} value={t.value} color={t.color} lines={t.lines} />
        ))}
      </div>

      {cost.executive_summary && (
        <p style={{ fontSize: 11, color: 'var(--text-secondary)', fontStyle: 'italic', margin: '8px 0' }}>
          {cost.executive_summary}
        </p>
      )}

      {/* Nav links */}
      <div style={{ display: 'flex', gap: 12, fontSize: 11, marginBottom: 8 }}>
        <button
          onClick={() => setView('table')}
          style={{ background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', padding: 0,
            fontWeight: view === 'table' ? 700 : 400 }}
        >
          Per-vulnerability breakdown →
        </button>
        {perVuln.length > 0 && (
          <button
            onClick={() => setView('breakdown')}
            style={{ background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', padding: 0,
              fontWeight: view === 'breakdown' ? 700 : 400 }}
          >
            How is this calculated? →
          </button>
        )}
      </div>

      {/* Per-vuln table */}
      {view === 'table' && (
        <div>
          <button onClick={() => setView('summary')}
            style={{ fontSize: 11, background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', padding: 0, marginBottom: 8 }}>
            ← Back
          </button>
          <table className="data-table">
            <thead>
              <tr><th>Vulnerability</th><th>Risk Exposure</th><th>Exploit Prob.</th><th>Downtime Cost</th></tr>
            </thead>
            <tbody>
              {perVuln.map((v, i) => (
                <tr key={i}>
                  <td>{v.title ?? v.vuln_id ?? '—'}</td>
                  <td>{usd(v.risk_assessment?.risk_exposure_usd ?? v.breach_risk?.total_risk_exposure_usd)}</td>
                  <td>
                    {v.risk_assessment?.exploitation_likelihood != null
                      ? `${(v.risk_assessment.exploitation_likelihood * 100).toFixed(0)}%`
                      : v.breach_risk?.probability_if_unpatched_30d != null
                        ? `${(v.breach_risk.probability_if_unpatched_30d * 100).toFixed(0)}%`
                        : '—'}
                  </td>
                  <td>{usd(v.production_impact?.total_downtime_cost_usd)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {cost.cost_model && (
            <p style={{ marginTop: 8, fontSize: 10, color: 'var(--text-muted)' }}>
              Model: {cost.cost_model.industry} · {usd(cost.cost_model.avg_downtime_cost_per_hour)}/hr avg
            </p>
          )}
        </div>
      )}

      {/* Calculation breakdown */}
      {view === 'breakdown' && perVuln.length > 0 && (
        <div>
          <button onClick={() => setView('summary')}
            style={{ fontSize: 11, background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', padding: 0, marginBottom: 12 }}>
            ← Back
          </button>

          {/* ── Aggregate: How the top-line numbers are calculated ── */}
          <div className="calc-section">
            <div className="calc-section-title">📊 How the Summary Numbers Are Calculated</div>

            {/* Total Risk Exposure */}
            <div className="calc-block">
              <div className="calc-block-header" style={{ color: 'var(--col-damage)' }}>
                Total Risk Exposure: {usd(agg.total_risk_exposure_usd)}
              </div>
              <div className="calc-block-explain">
                Sum of each vulnerability's risk exposure. Each one is: breach cost × exploit probability + regulatory fines + reputation damage.
              </div>
              {perVuln.map((v, i) => {
                const exp = v.breach_risk?.total_risk_exposure_usd ?? v.risk_assessment?.risk_exposure_usd ?? 0
                const formula = v.calculation_breakdown?.risk_exposure_formula
                return exp > 0 ? (
                  <div key={i} className="calc-block-row">
                    <span className="calc-block-vuln">{v.title ?? v.vuln_id ?? `Vuln ${i+1}`}</span>
                    <span className="calc-block-val">{usd(exp)}</span>
                    {formula && <div className="calc-block-formula">↳ {formula}</div>}
                  </div>
                ) : null
              })}
              <div className="calc-block-total">
                = {usd(agg.total_risk_exposure_usd)}
              </div>
            </div>

            {/* Downtime Cost */}
            <div className="calc-block">
              <div className="calc-block-header" style={{ color: 'var(--col-downtime)' }}>
                Downtime Cost: {usd(agg.total_patching_downtime_cost_usd)}
              </div>
              <div className="calc-block-explain">
                Estimated cost of taking systems offline to apply patches. Calculated as estimated downtime hours × hourly cost rate for each vulnerability.
              </div>
              {perVuln.map((v, i) => {
                const dt = v.production_impact
                if (!dt || !(dt.total_downtime_cost_usd > 0)) return null
                const formula = v.calculation_breakdown?.downtime_formula
                return (
                  <div key={i} className="calc-block-row">
                    <span className="calc-block-vuln">{v.title ?? v.vuln_id ?? `Vuln ${i+1}`}</span>
                    <span className="calc-block-val">{usd(dt.total_downtime_cost_usd)}</span>
                    <div className="calc-block-formula">
                      ↳ {formula ?? `${dt.estimated_downtime_hours?.toFixed(1) ?? '?'}h × ${usd(dt.downtime_cost_per_hour_usd)}/hr`}
                    </div>
                  </div>
                )
              })}
              <div className="calc-block-total">
                = {usd(agg.total_patching_downtime_cost_usd)}
              </div>
            </div>

            {/* Early Patch Savings */}
            <div className="calc-block">
              <div className="calc-block-header" style={{ color: 'var(--success)' }}>
                Early Patch Savings: {usd(agg.total_early_patch_savings_usd)}
              </div>
              <div className="calc-block-explain">
                How much risk-cost is eliminated by patching early. Calculated as each vulnerability's total risk exposure × risk reduction percentage from patching.
              </div>
              {perVuln.map((v, i) => {
                const eb = v.early_patch_benefit
                if (!eb || !(eb.cost_savings_usd > 0)) return null
                const formula = v.calculation_breakdown?.patch_savings_formula
                return (
                  <div key={i} className="calc-block-row">
                    <span className="calc-block-vuln">{v.title ?? v.vuln_id ?? `Vuln ${i+1}`}</span>
                    <span className="calc-block-val">{usd(eb.cost_savings_usd)}</span>
                    <div className="calc-block-formula">
                      ↳ {formula ?? `${usd(v.breach_risk?.total_risk_exposure_usd ?? 0)} risk × ${(eb.risk_reduction_percent ?? 0).toFixed(0)}% reduction`}
                    </div>
                    {eb.justification && (
                      <div className="calc-block-note">💡 {eb.justification}</div>
                    )}
                  </div>
                )
              })}
              <div className="calc-block-total">
                = {usd(agg.total_early_patch_savings_usd)}
              </div>
            </div>

            {/* Patching ROI */}
            <div className="calc-block">
              <div className="calc-block-header" style={{ color: 'var(--warning)' }}>
                Patching ROI: {(agg.roi_percentage ?? 0).toLocaleString('en-US', { maximumFractionDigits: 0 })}%
              </div>
              <div className="calc-block-explain">
                Return on Investment of patching. Measures how much risk-cost you avoid per dollar spent on patching downtime.
              </div>
              <div className="calc-block-formula-big">
                <div>ROI = (Net Benefit ÷ Downtime Cost) × 100</div>
                <div style={{ marginTop: 6 }}>
                  <strong>Net Benefit</strong> = Savings − Downtime Cost
                </div>
                <div>
                  = {usd(agg.total_early_patch_savings_usd)} − {usd(agg.total_patching_downtime_cost_usd)}
                </div>
                <div>
                  = <strong>{usd(agg.net_benefit_of_patching_usd)}</strong>
                </div>
                <div style={{ marginTop: 6 }}>
                  <strong>ROI</strong> = {usd(agg.net_benefit_of_patching_usd)} ÷ {usd(agg.total_patching_downtime_cost_usd)} × 100
                </div>
                <div>
                  = <strong>{(agg.roi_percentage ?? 0).toLocaleString('en-US', { maximumFractionDigits: 0 })}%</strong>
                </div>
                <div className="calc-block-note" style={{ marginTop: 8 }}>
                  A high ROI means the cost of patching (downtime) is tiny compared to the financial risk you're eliminating. In this case, every $1 spent on patching avoids ~${((agg.roi_percentage ?? 0) / 100).toFixed(0)} in potential breach/damage costs.
                </div>
              </div>
            </div>
          </div>

          {/* ── Per-vulnerability deep-dive ── */}
          <div style={{ marginTop: 16 }}>
            <div className="calc-section-title" style={{ marginBottom: 8 }}>🔍 Per-Vulnerability Breakdown</div>

            {/* Vulnerability selector */}
            {perVuln.length > 1 && (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                {perVuln.map((v, i) => (
                  <button
                    key={i}
                    onClick={() => setBreakdownIdx(i)}
                    style={{
                      fontSize: 10, padding: '2px 8px', borderRadius: 100,
                      border: '1px solid var(--border)',
                      background: breakdownIdx === i ? 'var(--accent)' : 'var(--bg-secondary)',
                      color: breakdownIdx === i ? 'white' : 'var(--text-secondary)',
                      cursor: 'pointer',
                    }}
                  >
                    {v.title ?? v.vuln_id ?? `Vuln ${i + 1}`}
                  </button>
                ))}
              </div>
            )}

            <div style={{
              background: 'var(--bg-secondary)',
              border: '1px solid var(--border)',
              borderRadius: 8,
              padding: '10px 12px',
            }}>
              <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 8, color: 'var(--text-primary)' }}>
                {perVuln[breakdownIdx]?.title ?? perVuln[breakdownIdx]?.vuln_id ?? `Vulnerability ${breakdownIdx + 1}`}
              </div>
              <BreakdownPanel v={perVuln[breakdownIdx]} />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
