import { useState } from 'react'
import type { RemediationResult, RemediationApproach } from '../../types'

interface Props { remediation: RemediationResult }

const TYPE_BADGE: Record<string, string> = {
  conservative: 'badge-conservative',
  balanced: 'badge-balanced',
  innovative: 'badge-innovative',
}

const STEPS_PREVIEW = 2

function CompactApproach({ a }: { a: RemediationApproach }) {
  const [expanded, setExpanded] = useState(false)
  const steps = a.steps ?? []
  const visible = expanded ? steps : steps.slice(0, STEPS_PREVIEW)
  const hidden = steps.length - STEPS_PREVIEW

  return (
    <div className="approach">
      <div className="approach-header">
        <span className={`badge ${TYPE_BADGE[a.approach_type] ?? ''}`}>{a.approach_type}</span>
        <span className="approach-name">#{a.rank} {a.approach_name}</span>
        <span className="approach-scores" style={{ marginLeft: 'auto' }}>
          {a.estimated_effort_hours != null && <span>⏱ {a.estimated_effort_hours}h</span>}
          {a.effectiveness_score != null && <span>✅ {a.effectiveness_score}/10</span>}
          {a.future_proofing_score != null && <span>🔮 {a.future_proofing_score}/10</span>}
        </span>
      </div>
      {a.description && (
        <div className="approach-desc">
          {a.description.length > 130 ? a.description.slice(0, 127) + '…' : a.description}
        </div>
      )}
      {steps.length > 0 && (
        <div className="approach-steps-compact">
          <ol className="approach-steps">
            {visible.map((step, i) => (
              <li key={i}>{step.length > 110 ? step.slice(0, 107) + '…' : step}</li>
            ))}
          </ol>
          {steps.length > STEPS_PREVIEW && (
            <button className="steps-toggle" onClick={() => setExpanded(e => !e)}>
              {expanded ? '▲ Show less' : `▼ ${hidden} more step${hidden !== 1 ? 's' : ''}`}
            </button>
          )}
        </div>
      )}
      {a.tools_required && a.tools_required.length > 0 && (
        <div className="approach-tools">
          {a.tools_required.map((t, ti) => <span key={ti} className="tool-tag">{t}</span>)}
        </div>
      )}
    </div>
  )
}

export function Remediation({ remediation }: Props) {
  const strategies = remediation.strategies ?? []
  if (!strategies.length) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No remediation strategies available.</p>

  return (
    <div>
      {strategies.map((strat, si) => (
        <div className="strategy" key={si}>
          <div className="strategy-title">{strat.title ?? strat.vuln_id ?? `Vulnerability ${si + 1}`}</div>
          {strat.approaches.map((a, ai) => <CompactApproach key={ai} a={a} />)}
        </div>
      ))}
    </div>
  )
}
