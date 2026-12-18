import './styles/global.css'

import { useEffect, useState } from 'react'
import { useSSE } from './hooks/useSSE'
import { apiUrl } from './utils/api'
import { downloadReportDoc, downloadDashboardDoc } from './utils/report'

import { Header } from './components/Header'
import { ControlBar } from './components/ControlBar'
import { cancelWorkflow } from './utils/api'
import { Pipeline } from './components/Pipeline'
import { ActivityLog } from './components/ActivityLog'
import { ResultCard } from './components/ResultCard'
import { HITLWidget } from './components/HITLWidget'
import { History } from './components/History'
import { ParticleBackground } from './components/ParticleBackground'
import {
  IconValidation, IconPriority, IconImpact,
  IconDowntime, IconDamage, IconPatch, IconRemediation, IconResearch,
} from './components/CardIcons'

import { Validation } from './components/results/Validation'
import { Priority } from './components/results/Priority'
import { Impact } from './components/results/Impact'
import { Downtime } from './components/results/Downtime'
import { DamageCost } from './components/results/DamageCost'
import { PatchBenefit } from './components/results/PatchBenefit'
import { Remediation } from './components/results/Remediation'
import { RemediationResearch } from './components/results/RemediationResearch'

type DashboardTab = 'validation' | 'analysis' | 'cost' | 'recommendation' | 'research'

function statusDot(isRunning: boolean, hasResult: boolean, hasError: boolean) {
  if (isRunning) return 'active'
  if (hasError) return 'error'
  if (hasResult) return 'success'
  return 'idle'
}

function statusText(isRunning: boolean, hasResult: boolean, hasError: boolean, stage: string) {
  if (isRunning) return `Running — ${stage.replace(/_/g, ' ')}`
  if (hasError) return 'Error'
  if (hasResult) return 'Complete'
  return 'Idle'
}

export default function App() {
  const {
    pipelineState,
    logs,
    result,
    error,
    isRunning,
    currentStage,
    stageData,
    addLog,
    resetBoards,
  } = useSSE()
  const [showHITL, setShowHITL] = useState(false)
  const [historyKey, setHistoryKey] = useState(0)
  const [activeTab, setActiveTab] = useState<DashboardTab | null>(null)

  // Show HITL widget when analysis is complete or awaiting
  useEffect(() => {
    if (currentStage === 'awaiting_human' || currentStage === 'complete') {
      setShowHITL(true)
    }
  }, [currentStage])

  async function handleRun(
    vulnData: string,
    models: { analysisModel: string; validationModel: string },
  ) {
    resetBoards()
    setShowHITL(false)
    addLog('Starting analysis…', 'info')

    try {
      const res = await fetch(apiUrl('/api/run'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vuln_data: vulnData,
          analysis_model: models.analysisModel,
          validation_model: models.validationModel,
        }),
      })
      const data = await res.json()
      if (!res.ok) {
        addLog(`Failed to start: ${data.detail ?? data.error ?? 'Unknown error'}`, 'error')
      } else {
        addLog(`Run started (id: ${data.run_id?.substring(0, 8)})`, 'success')
      }
    } catch {
      addLog('Network error — is the API server running?', 'error')
    }
  }

  function handleClear() {
    setShowHITL(false)
    setHistoryKey(k => k + 1)
    resetBoards()
  }

  function handleExportReport() {
    if (!result) return
    downloadReportDoc(result)
    addLog('Report exported as DOC.', 'success')
  }

  function handleExportDashboard() {
    if (!result) return
    downloadDashboardDoc(result)
    addLog('Dashboard exported as DOC.', 'success')
  }

  const hasResult = result != null
  const hasError  = error != null

  const currentCve =
    stageData.normalizing?.preview?.find(v => (v.cves ?? []).length > 0)?.cves?.[0]
    ?? result?.analysis?.priority_ranking?.find(p => p.vuln_id)?.vuln_id
    ?? '—'

  const dotStatus  = statusDot(isRunning, hasResult, hasError)
  const pillText   = statusText(isRunning, hasResult, hasError, currentStage)
  const analyzedData = result?.normalized_data ?? []

  return (
    <>
      <ParticleBackground />
      {isRunning && <div className="heatwave-overlay" aria-hidden="true" />}
      <Header dotStatus={dotStatus} statusText={pillText} />

      <main className="app">
        {isRunning && (
          <div className="loading-overlay" aria-hidden="true">
            <div className="loading-card">
              <div className="loading-spinner" />
              <div className="loading-title">Refreshing boards…</div>
              <div className="loading-sub">Processing new input</div>
            </div>
          </div>
        )}
        <ControlBar onRun={handleRun} onCancel={cancelWorkflow} onClear={handleClear} isRunning={isRunning} addLog={addLog} />

        <Pipeline state={pipelineState} isRunning={isRunning} stageData={stageData} />

        {hasError && (
          <div className="error-section">
            <div className="error-header">
              <span>⚠</span> Analysis Error
            </div>
            <pre className="error-body">{error}</pre>
          </div>
        )}

        <div className="log-grid">
          <ActivityLog logs={logs} />
          <div className="current-cve">
            <div className="current-cve-header">Current CVE</div>
            <div className="current-cve-value">{currentCve}</div>
            <div className="current-cve-sub">Active focus</div>
          </div>
        </div>

        {hasResult && result && (
          <div className="results-section">

            <div className="results-actions">
              <button className="export-dashboard-btn" onClick={handleExportDashboard}>
                Export Dashboard (DOC)
              </button>
              <button className="export-report-btn" onClick={handleExportReport}>
                Export Report (DOC)
              </button>
            </div>

            {/* ── Dashboard Tabs ── */}
            <div className="dashboard-tabs">
              {result.validation && (
                <button
                  className={`dashboard-tab tab-validation${activeTab === 'validation' ? ' tab-active' : ''}`}
                  onClick={() => setActiveTab(activeTab === 'validation' ? null : 'validation')}
                >
                  <span className="tab-icon"><IconValidation /></span>
                  <span className="tab-label">Validation</span>
                </button>
              )}
              {result.analysis && (
                <button
                  className={`dashboard-tab tab-analysis${activeTab === 'analysis' ? ' tab-active' : ''}`}
                  onClick={() => setActiveTab(activeTab === 'analysis' ? null : 'analysis')}
                >
                  <span className="tab-icon"><IconPriority /></span>
                  <span className="tab-label">Analysis</span>
                </button>
              )}
              {result.cost_analysis && (
                <button
                  className={`dashboard-tab tab-cost${activeTab === 'cost' ? ' tab-active' : ''}`}
                  onClick={() => setActiveTab(activeTab === 'cost' ? null : 'cost')}
                >
                  <span className="tab-icon"><IconDamage /></span>
                  <span className="tab-label">Cost</span>
                </button>
              )}
              {result.remediation && (
                <button
                  className={`dashboard-tab tab-remediation${activeTab === 'recommendation' ? ' tab-active' : ''}`}
                  onClick={() => setActiveTab(activeTab === 'recommendation' ? null : 'recommendation')}
                >
                  <span className="tab-icon"><IconRemediation /></span>
                  <span className="tab-label">Recommendation</span>
                </button>
              )}
              {result.remediation_research && (
                <button
                  className={`dashboard-tab tab-research${activeTab === 'research' ? ' tab-active' : ''}`}
                  onClick={() => setActiveTab(activeTab === 'research' ? null : 'research')}
                >
                  <span className="tab-icon"><IconResearch /></span>
                  <span className="tab-label">Research</span>
                </button>
              )}
            </div>

            {/* ── Tab Content ── */}
            <div className="dashboard-content">
              {activeTab === 'validation' && result.validation && (
                <div className="tab-panel" key="validation">
                  <ResultCard title="Validation" icon={<IconValidation />} colorClass="card-validation">
                    <Validation validation={result.validation} />
                  </ResultCard>
                </div>
              )}

              {activeTab === 'analysis' && result.analysis && (
                <div className="tab-panel" key="analysis">
                  <div className="tab-panel-grid">
                    <ResultCard title="Priority Ranking" icon={<IconPriority />} colorClass="card-priority">
                      <Priority analysis={result.analysis} />
                    </ResultCard>
                    <ResultCard title="Impact Assessment" icon={<IconImpact />} colorClass="card-impact">
                      <Impact analysis={result.analysis} />
                    </ResultCard>
                  </div>
                </div>
              )}

              {activeTab === 'cost' && result.cost_analysis && (
                <div className="tab-panel" key="cost">
                  <div className="tab-panel-grid">
                    <ResultCard title="Downtime Estimates" icon={<IconDowntime />} colorClass="card-downtime">
                      <Downtime cost={result.cost_analysis} />
                    </ResultCard>
                    <ResultCard title="Damage & Cost" icon={<IconDamage />} colorClass="card-damage">
                      <DamageCost cost={result.cost_analysis} />
                    </ResultCard>
                    <ResultCard title="Early Patch Benefit" icon={<IconPatch />} colorClass="card-patch">
                      <PatchBenefit cost={result.cost_analysis} />
                    </ResultCard>
                  </div>
                </div>
              )}

              {activeTab === 'recommendation' && result.remediation && (
                <div className="tab-panel" key="recommendation">
                  <ResultCard title="Recommendation Strategies" icon={<IconRemediation />} colorClass="card-remediation">
                    <Remediation remediation={result.remediation} />
                  </ResultCard>
                </div>
              )}

              {activeTab === 'research' && result.remediation_research && (
                <div className="tab-panel" key="research">
                  <ResultCard title="Historical Research" icon={<IconResearch />} colorClass="card-research">
                    <RemediationResearch research={result.remediation_research} />
                  </ResultCard>
                </div>
              )}
            </div>

            <div className="print-dashboard-full" aria-hidden="true">
              {result.validation && (
                <div className="tab-panel">
                  <ResultCard title="Validation" icon={<IconValidation />} colorClass="card-validation">
                    <Validation validation={result.validation} />
                  </ResultCard>
                </div>
              )}

              {result.analysis && (
                <div className="tab-panel">
                  <div className="tab-panel-grid">
                    <ResultCard title="Priority Ranking" icon={<IconPriority />} colorClass="card-priority">
                      <Priority analysis={result.analysis} />
                    </ResultCard>
                    <ResultCard title="Impact Assessment" icon={<IconImpact />} colorClass="card-impact">
                      <Impact analysis={result.analysis} />
                    </ResultCard>
                  </div>
                </div>
              )}

              {result.cost_analysis && (
                <div className="tab-panel">
                  <div className="tab-panel-grid">
                    <ResultCard title="Downtime Estimates" icon={<IconDowntime />} colorClass="card-downtime">
                      <Downtime cost={result.cost_analysis} />
                    </ResultCard>
                    <ResultCard title="Damage & Cost" icon={<IconDamage />} colorClass="card-damage">
                      <DamageCost cost={result.cost_analysis} />
                    </ResultCard>
                    <ResultCard title="Early Patch Benefit" icon={<IconPatch />} colorClass="card-patch">
                      <PatchBenefit cost={result.cost_analysis} />
                    </ResultCard>
                  </div>
                </div>
              )}

              {result.remediation && (
                <div className="tab-panel">
                  <ResultCard title="Recommendation Strategies" icon={<IconRemediation />} colorClass="card-remediation">
                    <Remediation remediation={result.remediation} />
                  </ResultCard>
                </div>
              )}

              {result.remediation_research && (
                <div className="tab-panel">
                  <ResultCard title="Historical Research" icon={<IconResearch />} colorClass="card-research">
                    <RemediationResearch research={result.remediation_research} />
                  </ResultCard>
                </div>
              )}

              <div className="analyzed-data-print">
                <h3>Analyzed Input Data (Normalized)</h3>
                <div className="analyzed-data-meta">Records: {analyzedData.length}</div>
                <pre>{JSON.stringify(analyzedData, null, 2)}</pre>
              </div>
            </div>

          </div>
        )}

        <History key={historyKey} />
      </main>

      <HITLWidget visible={showHITL} remediation={result?.remediation ?? null} analysis={result?.analysis ?? null} cost={result?.cost_analysis ?? null} />
    </>
  )
}
