import { useState } from 'react'
import type { RemediationApproach, AnalysisResult, CostAnalysisResult } from '../types'

interface PreflightModalProps {
  approach: RemediationApproach
  vulnTitle: string
  toolLabel: string
  toolColor: string
  toolButtonText: string
  analysis?: AnalysisResult | null
  cost?: CostAnalysisResult | null
  onConfirm: (crNumber: string) => void
  onCancel: () => void
}

const K8S_KEYS = ['kubernetes', 'kubectl', 'helm', 'k8s']
const DOCKER_KEYS = ['docker', 'container']

function blobOf(approach: RemediationApproach) {
  return [...(approach.tools_required ?? []), approach.approach_name, approach.description ?? '']
    .join(' ').toLowerCase()
}

export function PreflightModal({
  approach, vulnTitle, toolColor, toolButtonText,
  analysis, cost, onConfirm, onCancel,
}: PreflightModalProps) {
  const [crRaised, setCrRaised] = useState(false)
  const [crNumber, setCrNumber] = useState('')
  const [geography, setGeography] = useState('')
  const [backup, setBackup] = useState<'yes' | 'no' | ''>('')
  const [changeWindow, setChangeWindow] = useState('')
  const [approver, setApprover] = useState('')
  const [priority, setPriority] = useState<'low' | 'medium' | 'high' | 'critical'>('medium')
  const [notes, setNotes] = useState('')

  // Find affected servers by matching the vuln title against the analysis remediation_plan
  const remPlan = analysis?.remediation_plan ?? []
  const matched = remPlan.filter(item =>
    item.title?.toLowerCase() === vulnTitle.toLowerCase() ||
    vulnTitle.toLowerCase().includes((item.title ?? '').toLowerCase().slice(0, 20))
  )
  const planItems = matched.length > 0 ? matched : remPlan.slice(0, 1)

  const affectedServers = [...new Set(planItems.map(i => i.affected_asset).filter(Boolean))]
  const totalDowntimeMin = planItems.reduce((acc, i) => acc + (i.estimated_downtime_minutes ?? 0), 0)
  const rollback = planItems[0]?.rollback_plan ?? ''

  // Cross-check cost analysis for downtime data
  const costItem = cost?.per_vulnerability?.find(c =>
    c.title?.toLowerCase().includes(vulnTitle.toLowerCase().slice(0, 15))
  )
  const downtimeHours = costItem?.production_impact?.estimated_downtime_hours

  const blob = blobOf(approach)
  const hasK8s = K8S_KEYS.some(k => blob.includes(k))
  const hasDocker = DOCKER_KEYS.some(k => blob.includes(k))

  const isFormValid = geography.trim().length > 0 && backup !== '' && changeWindow && approver.trim().length > 0

  function raiseCR() {
    const cr = `CR-${new Date().getFullYear()}-${String(Math.floor(10000 + Math.random() * 90000))}`
    setCrNumber(cr)
    setCrRaised(true)
  }

  function fmtDowntime() {
    if (downtimeHours != null) return `${downtimeHours}h (cost model)`
    if (totalDowntimeMin > 0) return totalDowntimeMin >= 60 ? `~${(totalDowntimeMin / 60).toFixed(1)}h` : `~${totalDowntimeMin}min`
    return '—'
  }

  return (
    <div className="preflight-overlay" onClick={onCancel}>
      <div className="preflight-modal" onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div className="preflight-header" style={{ borderLeftColor: toolColor }}>
          <div className="preflight-header-text">
            <div className="preflight-title">⚡ Pre-flight Assessment</div>
            <div className="preflight-subtitle">{toolButtonText} · {vulnTitle}</div>
          </div>
          <button className="preflight-close" onClick={onCancel}>×</button>
        </div>

        {!crRaised ? (
          <>
            {/* Impact section */}
            <div className="preflight-section">
              <div className="preflight-section-label">📊 Impact Assessment</div>
              <div className="preflight-grid">
                <div className="preflight-kv">
                  <span className="preflight-k">Affected servers</span>
                  <span className="preflight-v">
                    {affectedServers.length > 0
                      ? affectedServers.join(', ')
                      : planItems.length > 0 ? `${planItems.length} server(s)` : '—'}
                  </span>
                </div>
                <div className="preflight-kv">
                  <span className="preflight-k">Estimated downtime</span>
                  <span className="preflight-v">{fmtDowntime()}</span>
                </div>
                <div className="preflight-kv">
                  <span className="preflight-k">K8s workloads</span>
                  <span className="preflight-v" style={{ color: hasK8s ? 'var(--warning)' : 'inherit' }}>
                    {hasK8s ? '⚠ Detected — rolling update required' : 'None detected'}
                  </span>
                </div>
                <div className="preflight-kv">
                  <span className="preflight-k">Containers</span>
                  <span className="preflight-v">
                    {hasDocker ? '🐳 Docker workloads present' : 'None detected'}
                  </span>
                </div>
                {rollback && (
                  <div className="preflight-kv preflight-kv-wide">
                    <span className="preflight-k">Rollback plan</span>
                    <span className="preflight-v">{rollback}</span>
                  </div>
                )}
                {planItems[0]?.current_version && (
                  <div className="preflight-kv">
                    <span className="preflight-k">Version change</span>
                    <span className="preflight-v">
                      {planItems[0].current_version} → {planItems[0].target_version ?? '?'}
                    </span>
                  </div>
                )}
              </div>
            </div>

            {/* Approach summary */}
            <div className="preflight-section">
              <div className="preflight-section-label">🔧 Approach</div>
              <div className="preflight-approach-summary">
                <span className={`badge badge-${approach.approach_type}`}>{approach.approach_type}</span>
                <strong style={{ fontSize: 12 }}>{approach.approach_name}</strong>
                <span className="preflight-scores">
                  {approach.estimated_effort_hours != null && `⏱ ${approach.estimated_effort_hours}h`}
                  {approach.effectiveness_score != null && `  ✅ ${approach.effectiveness_score}/10`}
                  {approach.future_proofing_score != null && `  🔮 ${approach.future_proofing_score}/10`}
                </span>
              </div>
              {approach.description && (
                <div className="preflight-approach-desc">{approach.description}</div>
              )}
            </div>

            {/* CR Form */}
            <div className="preflight-section">
              <div className="preflight-section-label">📋 Change Request</div>
              <div className="preflight-form">
                <label className="preflight-field">
                  <span className="preflight-field-label">Geography / Region <span className="req">*</span></span>
                  <input
                    type="text"
                    className="preflight-input"
                    placeholder="e.g. US-East, EU-West, APAC"
                    value={geography}
                    onChange={e => setGeography(e.target.value)}
                  />
                </label>

                <label className="preflight-field">
                  <span className="preflight-field-label">Backup / failover available <span className="req">*</span></span>
                  <div className="preflight-radio-group">
                    <label className="preflight-radio">
                      <input type="radio" name="pf-backup" checked={backup === 'yes'} onChange={() => setBackup('yes')} />
                      Yes
                    </label>
                    <label className="preflight-radio">
                      <input type="radio" name="pf-backup" checked={backup === 'no'} onChange={() => setBackup('no')} />
                      No
                    </label>
                  </div>
                </label>

                <label className="preflight-field">
                  <span className="preflight-field-label">Scheduled change window <span className="req">*</span></span>
                  <input
                    type="datetime-local"
                    className="preflight-input"
                    value={changeWindow}
                    onChange={e => setChangeWindow(e.target.value)}
                  />
                </label>

                <label className="preflight-field">
                  <span className="preflight-field-label">Approver <span className="req">*</span></span>
                  <input
                    type="text"
                    className="preflight-input"
                    placeholder="Name or email"
                    value={approver}
                    onChange={e => setApprover(e.target.value)}
                  />
                </label>

                <label className="preflight-field">
                  <span className="preflight-field-label">Priority</span>
                  <select className="preflight-input" value={priority} onChange={e => setPriority(e.target.value as typeof priority)}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </label>

                <label className="preflight-field preflight-field-wide">
                  <span className="preflight-field-label">Notes</span>
                  <textarea
                    className="preflight-input preflight-textarea"
                    placeholder="Special instructions, exclusions, maintenance notes…"
                    value={notes}
                    onChange={e => setNotes(e.target.value)}
                    rows={2}
                  />
                </label>
              </div>
            </div>

            <div className="preflight-actions">
              <button className="preflight-cancel-btn" onClick={onCancel}>Cancel</button>
              <button
                className="preflight-raise-btn"
                disabled={!isFormValid}
                onClick={raiseCR}
              >
                Raise Change Request →
              </button>
            </div>
          </>
        ) : (
          /* CR raised — confirmation screen */
          <div className="preflight-cr-success">
            <div className="preflight-cr-badge">
              <div className="preflight-cr-label">Change Request Raised</div>
              <div className="preflight-cr-number">{crNumber}</div>
              <div className="preflight-cr-status">Pending Approval · {approver}</div>
            </div>

            <div className="preflight-cr-summary">
              {affectedServers.length > 0 && <div><strong>Servers:</strong> {affectedServers.join(', ')}</div>}
              <div><strong>Window:</strong> {changeWindow ? new Date(changeWindow).toLocaleString() : '—'}</div>
              <div><strong>Region:</strong> {geography}</div>
              <div><strong>Backup:</strong> {backup === 'yes' ? '✅ Available' : '⚠ Not available'}</div>
              <div><strong>Priority:</strong> {priority.charAt(0).toUpperCase() + priority.slice(1)}</div>
              {hasK8s && <div><strong>K8s:</strong> Rolling update strategy required</div>}
              {notes && <div><strong>Notes:</strong> {notes}</div>}
            </div>

            <div className="preflight-actions">
              <button className="preflight-cancel-btn" onClick={onCancel}>Close</button>
              <button
                className="ansible-btn"
                style={{ background: `linear-gradient(135deg, ${toolColor}, ${toolColor}cc)` }}
                onClick={() => onConfirm(crNumber)}
              >
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                  <polygon points="5 3 19 12 5 21 5 3" />
                </svg>
                {toolButtonText}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
