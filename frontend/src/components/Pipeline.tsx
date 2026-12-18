import { useState, useRef, useEffect } from 'react'
import type { PipelineState, StageData, NormDiffEntry } from '../hooks/useSSE'
import { STAGE_ORDER, STAGE_LABELS } from '../utils/stageMap'
import type { PipelineStage } from '../types'

// Stage SVG icons
const ICONS: Record<PipelineStage, React.ReactNode> = {
  sanitizing: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    </svg>
  ),
  normalizing: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <line x1="8" y1="6" x2="21" y2="6" /><line x1="8" y1="12" x2="21" y2="12" /><line x1="8" y1="18" x2="21" y2="18" />
      <line x1="3" y1="6" x2="3.01" y2="6" /><line x1="3" y1="12" x2="3.01" y2="12" /><line x1="3" y1="18" x2="3.01" y2="18" />
    </svg>
  ),
  analyzing: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
    </svg>
  ),
  validating: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <polyline points="20 6 9 17 4 12" />
    </svg>
  ),
  cost_analyzing: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <line x1="12" y1="1" x2="12" y2="23" /><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6" />
    </svg>
  ),
  generating_remediation: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />
    </svg>
  ),
  deep_searching: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
      <line x1="11" y1="8" x2="11" y2="14" /><line x1="8" y1="11" x2="14" y2="11" />
    </svg>
  ),
  awaiting_human: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" /><circle cx="12" cy="7" r="4" />
    </svg>
  ),
}

const STATUS_LABELS = {
  pending: 'Pending',
  running: 'Running',
  completed: 'Done',
  error: 'Error',
}

// ── Tooltip content builders ──────────────────────────────────────

function DiffSection({ label, items, color }: { label: string; items: { field: string; value: string }[]; color: string }) {
  if (!items.length) return null
  return (
    <>
      <div className="tt-section-title" style={{ color }}>{label} ({items.length})</div>
      <div style={{ maxHeight: 120, overflowY: 'auto', marginBottom: 6 }}>
        {items.map((it, i) => (
          <div key={i} style={{ display: 'flex', gap: 8, fontSize: 11, padding: '1px 0', borderBottom: '1px solid rgba(255,255,255,.06)' }}>
            <code style={{ color: '#94a3b8', minWidth: 140 }}>{it.field}</code>
            <span style={{ color: '#cbd5e1', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{it.value}</span>
          </div>
        ))}
      </div>
    </>
  )
}

function NormDiffVuln({ entry }: { entry: NormDiffEntry }) {
  const [open, setOpen] = useState(false)
  return (
    <div style={{ marginBottom: 4 }}>
      <div
        onClick={() => setOpen(!open)}
        style={{ cursor: 'pointer', display: 'flex', gap: 8, alignItems: 'center', padding: '4px 0' }}
      >
        <span style={{ fontSize: 11, opacity: .6 }}>{open ? '▾' : '▸'}</span>
        <span style={{ flex: 1, fontSize: 12 }}>{entry.title}</span>
        <span style={{ fontSize: 10, color: '#22c55e' }}>✅{entry.extracted.length}</span>
        <span style={{ fontSize: 10, color: '#ef4444' }}>❌{entry.dropped.length}</span>
        <span style={{ fontSize: 10, color: '#60a5fa' }}>🆕{entry.computed.length}</span>
      </div>
      {open && (
        <div style={{ paddingLeft: 12 }}>
          <DiffSection label="✅ Extracted" items={entry.extracted} color="#22c55e" />
          <DiffSection label="❌ Dropped" items={entry.dropped} color="#ef4444" />
          <DiffSection label="🆕 Computed" items={entry.computed} color="#60a5fa" />
        </div>
      )}
    </div>
  )
}

function NormalizeTooltip({ data }: { data: StageData['normalizing'] }) {
  if (!data) return <p className="tt-empty">Run the pipeline to see normalized data here.</p>
  const sev: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#6b7280' }
  const totalDropped = (data.diff ?? []).reduce((s, d) => s + d.dropped.length, 0)
  return (
    <div>
      <div className="tt-stat-row">
        <span className="tt-stat-label">Findings normalized</span>
        <span className="tt-stat-value">{data.total}</span>
      </div>
      {data.diff && (
        <div className="tt-stat-row">
          <span className="tt-stat-label">Fields dropped (total)</span>
          <span className="tt-stat-value" style={{ color: totalDropped > 0 ? '#f97316' : '#22c55e' }}>{totalDropped}</span>
        </div>
      )}
      <div className="tt-divider" />
      <div className="tt-section-title">Preview (first {data.preview.length})</div>
      {data.preview.map((v, i) => (
        <div key={i} className="tt-vuln-row">
          <div className="tt-vuln-title">{v.title ?? v.id}</div>
          <div className="tt-vuln-meta">
            <span style={{ color: sev[v.severity] ?? '#888', fontWeight: 600 }}>{v.severity?.toUpperCase()}</span>
            {v.cvss_v3_score > 0 && <span> · CVSSv3 {v.cvss_v3_score}</span>}
            {v.hostname && <span> · {v.hostname}</span>}
            {v.cves?.length > 0 && <span> · {v.cves.join(', ')}</span>}
          </div>
        </div>
      ))}
      {data.diff && data.diff.length > 0 && (
        <>
          <div className="tt-divider" />
          <div className="tt-section-title">Payload Diff — Raw vs Normalized (click to expand)</div>
          {data.diff.map((d, i) => <NormDiffVuln key={i} entry={d} />)}
        </>
      )}
    </div>
  )
}

function AnalyzeTooltip({ data }: { data: StageData['analyzing'] }) {
  if (!data) return <p className="tt-empty">Run the pipeline to see LLM analysis here.</p>
  const s = data.summary as Record<string, number> | undefined
  return (
    <div>
      {data.model && (
        <div className="tt-stat-row">
          <span className="tt-stat-label">Model</span>
          <span className="tt-stat-value tt-mono">{data.model}</span>
        </div>
      )}
      {s && (
        <>
          <div className="tt-divider" />
          <div className="tt-section-title">Summary</div>
          <div className="tt-grid-2">
            {(['critical_count','high_count','medium_count','low_count'] as const).map(k => (
              <div key={k} className="tt-kv">
                <span className="tt-kv-key">{k.replace('_count','').replace('_',' ')}</span>
                <span className="tt-kv-val">{s[k] ?? 0}</span>
              </div>
            ))}
            {s.exploitable_count != null && (
              <div className="tt-kv">
                <span className="tt-kv-key">exploitable</span>
                <span className="tt-kv-val" style={{ color: '#ef4444' }}>{s.exploitable_count}</span>
              </div>
            )}
            {s.assets_affected != null && (
              <div className="tt-kv">
                <span className="tt-kv-key">assets affected</span>
                <span className="tt-kv-val">{s.assets_affected}</span>
              </div>
            )}
          </div>
        </>
      )}
      {data.priority_ranking && data.priority_ranking.length > 0 && (
        <>
          <div className="tt-divider" />
          <div className="tt-section-title">Top priorities</div>
          {data.priority_ranking.slice(0, 4).map((p, i) => (
            <div key={i} className="tt-priority-row">
              <span className="tt-priority-rank">#{p.rank}</span>
              <div>
                <div className="tt-priority-title">{p.title ?? `Vuln ${p.rank}`}</div>
                <div className="tt-priority-meta">{p.risk_level} · {p.urgency}</div>
              </div>
            </div>
          ))}
        </>
      )}
      {data.impact_assessment && (
        <>
          <div className="tt-divider" />
          <div className="tt-section-title">Impact</div>
          {Object.entries(data.impact_assessment as Record<string,string>).map(([k,v]) => (
            <div key={k} className="tt-impact-row">
              <span className="tt-kv-key">{k.replace(/_/g,' ')}</span>
              <span className="tt-impact-val">{String(v)}</span>
            </div>
          ))}
        </>
      )}
    </div>
  )
}

function ValidateTooltip({ data }: { data: StageData['validating'] }) {
  if (!data) return <p className="tt-empty">Run the pipeline to see validation results here.</p>
  const statusColor = data.status === 'passed' ? '#22c55e' : data.status === 'failed' ? '#ef4444' : '#eab308'
  const checkIcon = (s: string) => s === 'pass' ? '✓' : s === 'fail' ? '✗' : '⚠'
  const checkColor = (s: string) => s === 'pass' ? '#22c55e' : s === 'fail' ? '#ef4444' : '#eab308'
  return (
    <div>
      <div className="tt-stat-row">
        <span className="tt-stat-label">Status</span>
        <span className="tt-stat-value" style={{ color: statusColor, fontWeight: 700 }}>{data.status?.toUpperCase()}</span>
      </div>
      <div className="tt-stat-row">
        <span className="tt-stat-label">Confidence</span>
        <span className="tt-stat-value">
          {typeof data.confidence === 'number' ? `${(data.confidence * 100).toFixed(0)}%` : data.confidence}
        </span>
      </div>
      {data.model && (
        <div className="tt-stat-row">
          <span className="tt-stat-label">Validator model</span>
          <span className="tt-stat-value tt-mono">{data.model}</span>
        </div>
      )}
      {data.summary && (
        <>
          <div className="tt-divider" />
          <p className="tt-summary">{data.summary}</p>
        </>
      )}
      {data.checks && data.checks.length > 0 && (
        <>
          <div className="tt-divider" />
          <div className="tt-section-title">Checks</div>
          {data.checks.map((c, i) => (
            <div key={i} className="tt-check-row">
              <span style={{ color: checkColor(c.status), fontWeight: 700, minWidth: 14 }}>{checkIcon(c.status)}</span>
              <div>
                <div className="tt-check-name">{c.check_name}</div>
                {c.details && <div className="tt-check-detail">{c.details}</div>}
              </div>
            </div>
          ))}
        </>
      )}
    </div>
  )
}

// ── Tooltip wrapper ───────────────────────────────────────────────

const TOOLTIP_STAGES: Partial<Record<PipelineStage, string>> = {
  normalizing: 'Normalized Data',
  analyzing: 'LLM Analysis',
  validating: 'Validation Report',
}

function StageNode({
  stage, status, stageData, isLast,
}: {
  stage: PipelineStage
  status: string
  stageData: StageData
  isLast: boolean
}) {
  const [open, setOpen] = useState(false)
  const nodeRef = useRef<HTMLDivElement>(null)
  const tooltipRef = useRef<HTMLDivElement>(null)
  const hasTooltip = stage in TOOLTIP_STAGES
  const hasData =
    (stage === 'normalizing' && !!stageData.normalizing) ||
    (stage === 'analyzing' && !!stageData.analyzing) ||
    (stage === 'validating' && !!stageData.validating)

  // Close on outside click
  useEffect(() => {
    if (!open) return
    function handler(e: MouseEvent) {
      if (
        nodeRef.current && !nodeRef.current.contains(e.target as Node) &&
        tooltipRef.current && !tooltipRef.current.contains(e.target as Node)
      ) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [open])

  return (
    <div style={{ display: 'flex', alignItems: 'center' }}>
      <div
        ref={nodeRef}
        className={`pipeline-stage ${status}${hasTooltip ? ' has-tooltip' : ''}`}
        onMouseEnter={() => hasTooltip && setOpen(true)}
        onMouseLeave={(e) => {
          // Keep open if moving into the tooltip panel itself
          if (tooltipRef.current?.contains(e.relatedTarget as Node)) return
          setOpen(false)
        }}
      >
        <div className="stage-icon">{ICONS[stage]}</div>
        <span className="stage-label">{STAGE_LABELS[stage]}</span>
        <span className="stage-status">{STATUS_LABELS[status as keyof typeof STATUS_LABELS] ?? status}</span>
        {hasTooltip && hasData && <span className="tt-hint">●</span>}

        {open && hasTooltip && (
          <div
            ref={tooltipRef}
            className="stage-tooltip"
            onMouseLeave={() => setOpen(false)}
          >
            <div className="tt-header">{TOOLTIP_STAGES[stage]}</div>
            {stage === 'normalizing' && <NormalizeTooltip data={stageData.normalizing} />}
            {stage === 'analyzing'  && <AnalyzeTooltip  data={stageData.analyzing}  />}
            {stage === 'validating' && <ValidateTooltip data={stageData.validating} />}
          </div>
        )}
      </div>
      {!isLast && (
        <div className={`connector ${status === 'completed' ? 'completed' : status === 'running' ? 'active' : ''}`} />
      )}
    </div>
  )
}

interface PipelineProps {
  state: PipelineState
  isRunning: boolean
  stageData: StageData
}

export function Pipeline({ state, isRunning, stageData }: PipelineProps) {
  return (
    <div className={`pipeline-section${isRunning ? ' running' : ''}`}>
      <div className="pipeline-stages">
        {STAGE_ORDER.map((stage, idx) => (
          <StageNode
            key={stage}
            stage={stage}
            status={state[stage]}
            stageData={stageData}
            isLast={idx === STAGE_ORDER.length - 1}
          />
        ))}
      </div>
    </div>
  )
}
