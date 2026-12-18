import { useState, useRef, useEffect } from 'react'
import { apiUrl } from '../utils/api'
import type { RemediationApproach, RemediationResult, AnalysisResult, CostAnalysisResult } from '../types'
import { PreflightModal } from './PreflightModal'

interface Message {
  type: 'system' | 'user' | 'success' | 'warning' | 'error'
  text: string
}

interface HITLWidgetProps {
  visible: boolean
  remediation: RemediationResult | null
  analysis?: AnalysisResult | null
  cost?: CostAnalysisResult | null
}

const ANALYSIS_MODEL_KEY = 'analysisModel'
const VALIDATION_MODEL_KEY = 'validationModel'
const DEFAULT_ANALYSIS_MODEL = 'gemini-2.5-pro'
const DEFAULT_VALIDATION_MODEL = 'gemini-2.5-flash-lite'
const ALLOWED_MODELS = new Set([
  'gemini-2.5-flash-lite',
  'gemini-2.5-flash',
  'gemini-2.5-pro',
  'gemini-3-flash-preview',
  'gemini-3-pro-preview',
  'deep-research-preview-04-2026',
  'gemma-3-1b-it',
  'gemma-3-4b-it',
  'gemma-3-12b-it',
  'gemma-3-27b-it',
  'gemma-3n-e4b-it',
  'gemma-3n-e2b-it',
  'gemma-4-26b-a4b-it',
  'gemma-4-31b-it',
])

function getStoredModel(key: string, fallback: string): string {
  try {
    const value = localStorage.getItem(key)
    return value && ALLOWED_MODELS.has(value) ? value : fallback
  } catch {
    return fallback
  }
}

const ChatIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
  </svg>
)

/* ── Tool detection + launcher (mirrored from Remediation.tsx) ── */

interface AutoTool {
  key: string
  label: string
  buttonText: string
  runningText: string
  jobPrefix: string
  color: string
}

const TOOLS: AutoTool[] = [
  { key: 'ansible',    label: 'Ansible',    buttonText: 'Launch Ansible Playbook',    runningText: 'Launching playbook',    jobPrefix: 'AWX Job',        color: '#e00' },
  { key: 'terraform',  label: 'Terraform',  buttonText: 'Run Terraform Apply',        runningText: 'Running terraform',     jobPrefix: 'TF Run',         color: '#7b42bc' },
  { key: 'docker',     label: 'Docker',     buttonText: 'Deploy Container',           runningText: 'Deploying container',   jobPrefix: 'Container',      color: '#0db7ed' },
  { key: 'kubernetes', label: 'Kubernetes', buttonText: 'Apply K8s Manifest',         runningText: 'Applying manifest',     jobPrefix: 'K8s Deploy',     color: '#326ce5' },
  { key: 'kubectl',    label: 'Kubernetes', buttonText: 'Apply K8s Manifest',         runningText: 'Applying manifest',     jobPrefix: 'K8s Deploy',     color: '#326ce5' },
  { key: 'helm',       label: 'Helm',       buttonText: 'Helm Upgrade',               runningText: 'Running helm upgrade',  jobPrefix: 'Helm Release',   color: '#0f1689' },
  { key: 'chef',       label: 'Chef',       buttonText: 'Run Chef Cookbook',           runningText: 'Running cookbook',       jobPrefix: 'Chef Run',       color: '#f09820' },
  { key: 'puppet',     label: 'Puppet',     buttonText: 'Apply Puppet Manifest',      runningText: 'Applying manifest',     jobPrefix: 'Puppet Run',     color: '#ffae1a' },
  { key: 'salt',       label: 'SaltStack',  buttonText: 'Execute Salt State',         runningText: 'Executing salt state',  jobPrefix: 'Salt Job',       color: '#57b8ff' },
]

const DEFAULT_TOOL: AutoTool = {
  key: 'generic', label: 'Automation', buttonText: 'Launch Remediation Job',
  runningText: 'Launching job', jobPrefix: 'Job', color: '#e00',
}

function detectTool(approach: RemediationApproach): AutoTool {
  const blob = [
    ...(approach.tools_required ?? []),
    approach.approach_name,
    approach.description ?? '',
    ...(approach.steps ?? []),
  ].join(' ').toLowerCase()
  for (const tool of TOOLS) {
    if (blob.includes(tool.key)) return tool
  }
  return DEFAULT_TOOL
}

function RecommendLauncher({
  approach, vulnTitle, analysis, cost
}: {
  approach: RemediationApproach
  vulnTitle: string
  analysis?: AnalysisResult | null
  cost?: CostAnalysisResult | null
}) {
  const [state, setState] = useState<'idle' | 'preflight' | 'launching' | 'launched'>('idle')
  const [crNumber, setCrNumber] = useState('')
  const tool = detectTool(approach)
  const jobId = Math.floor(1000 + Math.random() * 9000)

  function handleConfirm(cr: string) {
    setCrNumber(cr)
    setState('launching')
    setTimeout(() => setState('launched'), 1800)
  }

  return (
    <>
      <div className="hitl-recommend-approach">
        <div className="hitl-recommend-approach-name">
          <span className={`badge badge-${approach.approach_type}`}>{approach.approach_type}</span>
          <span>{approach.approach_name}</span>
        </div>
        {approach.description && (
          <div className="hitl-approach-desc">
            {approach.description.length > 70 ? approach.description.slice(0, 67) + '…' : approach.description}
          </div>
        )}
        {approach.tools_required && approach.tools_required.length > 0 && (
          <div className="hitl-recommend-tools">
            {approach.tools_required.map((t, i) => <span key={i} className="tool-tag">{t}</span>)}
          </div>
        )}
        <div className="hitl-recommend-launch">
          {state === 'idle' && (
            <button
              className="ansible-btn"
              style={{ background: `linear-gradient(135deg, ${tool.color}, ${tool.color}cc)` }}
              onClick={() => setState('preflight')}
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}><polygon points="5 3 19 12 5 21 5 3" /></svg>
              {tool.buttonText}
            </button>
          )}
          {state === 'preflight' && (
            <span className="ansible-status" style={{ fontSize: 10, color: 'var(--accent)' }}>⚡ Pre-flight check open…</span>
          )}
          {state === 'launching' && (
            <span className="ansible-status ansible-running" style={{ fontSize: 10 }}>
              <span className="btn-spinner" /> {tool.runningText}…
            </span>
          )}
          {state === 'launched' && (
            <span className="ansible-status ansible-done" style={{ fontSize: 10 }}>
              ✅ <a href="#" onClick={e => e.preventDefault()} className="ansible-job-link">
                {tool.jobPrefix} #{jobId} · {crNumber} — {vulnTitle}
              </a>
            </span>
          )}
        </div>
      </div>
      {state === 'preflight' && (
        <PreflightModal
          approach={approach}
          vulnTitle={vulnTitle}
          toolLabel={tool.label}
          toolColor={tool.color}
          toolButtonText={tool.buttonText}
          analysis={analysis}
          cost={cost}
          onConfirm={handleConfirm}
          onCancel={() => setState('idle')}
        />
      )}
    </>
  )
}

export function HITLWidget({ visible, remediation, analysis, cost }: HITLWidgetProps) {
  const [open, setOpen] = useState(false)
  const [input, setInput] = useState('')
  const [tab, setTab] = useState<'chat' | 'recommend'>('chat')
  const [messages, setMessages] = useState<Message[]>([
    { type: 'system', text: 'Analysis complete. Enter your decision: type "proceed" to continue, or "perform the analysis again because <reason>" to re-analyze.' }
  ])
  const messagesEndRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (messagesEndRef.current) {
      messagesEndRef.current.scrollIntoView({ behavior: 'smooth' })
    }
  }, [messages])

  if (!visible) return null

  function addMessage(type: Message['type'], text: string) {
    setMessages(prev => [...prev, { type, text }])
  }

  async function handleSend() {
    const text = input.trim()
    if (!text) return

    addMessage('user', text)
    setInput('')

    try {
      const analysisModel = getStoredModel(ANALYSIS_MODEL_KEY, DEFAULT_ANALYSIS_MODEL)
      const validationModel = getStoredModel(VALIDATION_MODEL_KEY, DEFAULT_VALIDATION_MODEL)
      const res = await fetch(apiUrl('/api/human-decision'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision: text,
          analysis_model: analysisModel,
          validation_model: validationModel,
        }),
      })
      const data = await res.json()

      if (!res.ok) {
        addMessage('error', data.detail ?? 'Request failed.')
        return
      }

      if (data.accepted) {
        if (data.action === 'reanalyze') {
          addMessage('success', 'Re-analysis approved. Restart the workflow to trigger re-analysis.')
        } else {
          addMessage('success', 'Decision accepted. Proceeding with the remediation plan.')
          setOpen(false)
        }
      } else if (data.needs_input) {
        addMessage('warning', data.message)
      } else {
        addMessage('error', data.reason ?? 'Decision rejected.')
      }
    } catch {
      addMessage('error', 'Network error — is the API server running?')
    }
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter') handleSend()
  }

  return (
    <div className="hitl-widget">
      {open && (
        <div className="hitl-panel">
          <div className="hitl-panel-header">
            <span className="hitl-panel-title">🤖 Recommendation Agent</span>
            <button className="hitl-close-btn" onClick={() => setOpen(false)}>×</button>
          </div>

          {/* Tab bar */}
          <div className="hitl-tab-bar">
            <button
              className={`hitl-tab${tab === 'chat' ? ' active' : ''}`}
              onClick={() => setTab('chat')}
            >Chat</button>
            <button
              className={`hitl-tab${tab === 'recommend' ? ' active' : ''}`}
              onClick={() => setTab('recommend')}
            >Recommendations</button>
          </div>

          {/* Chat tab */}
          {tab === 'chat' && (
            <>
              <div className="hitl-messages">
                {messages.map((m, i) => (
                  <div className={`hitl-msg ${m.type}`} key={i}>{m.text}</div>
                ))}
                <div ref={messagesEndRef} />
              </div>
              <div className="hitl-input-row">
                <input
                  className="hitl-input"
                  type="text"
                  placeholder='e.g. "proceed" or "re-analyze because…"'
                  value={input}
                  onChange={e => setInput(e.target.value)}
                  onKeyDown={handleKeyDown}
                />
                <button className="hitl-send-btn" onClick={handleSend}>Send</button>
              </div>
            </>
          )}

          {/* Recommendations tab */}
          {tab === 'recommend' && (
            <div className="hitl-recommend-panel">
              {!remediation?.strategies?.length ? (
                <p className="hitl-recommend-empty">No recommendations available yet. Run the pipeline first.</p>
              ) : (
                remediation.strategies.map((strat, si) => (
                  <div key={si} className="hitl-recommend-strat">
                    <div className="hitl-recommend-strat-title">
                      {strat.title ?? strat.vuln_id ?? `Vulnerability ${si + 1}`}
                    </div>
                    {strat.approaches.map((a, ai) => (
                      <RecommendLauncher key={ai} approach={a} vulnTitle={strat.title ?? strat.vuln_id ?? `Vuln ${si + 1}`} analysis={analysis} cost={cost} />
                    ))}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      )}
      <button className="hitl-toggle" onClick={() => setOpen(o => !o)} title="Recommendation Agent">
        <ChatIcon />
        {!open && <div className="hitl-badge" />}
      </button>
    </div>
  )
}
