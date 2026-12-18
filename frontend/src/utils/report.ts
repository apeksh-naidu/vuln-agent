import type { WorkflowResult } from '../types'

function safe(value: unknown, fallback = 'N/A'): string {
  if (value === null || value === undefined || value === '') return fallback
  return String(value)
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function usd(value: unknown): string {
  if (typeof value !== 'number' || Number.isNaN(value)) return 'N/A'
  return `$${value.toLocaleString()}`
}

function docShell(title: string, body: string): string {
  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: Calibri, Arial, sans-serif; margin: 24px; color: #111; font-size: 12pt; }
    h1 { font-size: 22pt; margin-bottom: 4px; }
    h2 { font-size: 16pt; margin-top: 22px; margin-bottom: 8px; }
    h3 { font-size: 13pt; margin-top: 14px; margin-bottom: 6px; }
    p, li { line-height: 1.45; }
    ul { margin-top: 4px; }
    .muted { color: #555; font-size: 10pt; }
    table { border-collapse: collapse; width: 100%; margin-top: 6px; }
    th, td { border: 1px solid #ccc; text-align: left; padding: 6px; vertical-align: top; }
    th { background: #f2f2f2; }
    pre { white-space: pre-wrap; word-break: break-word; background: #fafafa; border: 1px solid #ddd; padding: 10px; font-size: 9pt; }
    .page-break { page-break-before: always; }
  </style>
</head>
<body>
${body}
</body>
</html>`
}

function downloadDoc(fileBaseName: string, html: string) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const fileName = `${fileBaseName}-${stamp}.doc`
  const blob = new Blob([html], { type: 'application/msword;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = fileName
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}

function buildReportDocHtml(result: WorkflowResult): string {
  const now = new Date().toISOString()
  const analysis = result.analysis
  const validation = result.validation
  const cost = result.cost_analysis
  const remediation = result.remediation
  const research = result.remediation_research
  const rankings = analysis?.priority_ranking ?? []
  const strategies = remediation?.strategies ?? []
  let html = `<h1>Vulnerability Analysis Report</h1><div class="muted">Generated: ${escapeHtml(now)}</div>`

  html += '<h2>Executive Summary</h2>'
  if (analysis?.summary) {
    html += `<ul>
      <li>Total vulnerabilities: ${escapeHtml(safe(analysis.summary.total_vulnerabilities))}</li>
      <li>Critical: ${escapeHtml(safe(analysis.summary.critical_count))}</li>
      <li>High: ${escapeHtml(safe(analysis.summary.high_count))}</li>
      <li>Medium: ${escapeHtml(safe(analysis.summary.medium_count))}</li>
      <li>Low: ${escapeHtml(safe(analysis.summary.low_count))}</li>
      <li>Assets affected: ${escapeHtml(safe(analysis.summary.assets_affected))}</li>
      <li>Exploitable findings: ${escapeHtml(safe(analysis.summary.exploitable_count))}</li>
    </ul>`
  } else {
    html += '<p>Summary unavailable.</p>'
  }

  html += '<h2>Validation</h2>'
  if (validation) {
    html += `<ul>
      <li>Status: ${escapeHtml(safe(validation.validation_status))}</li>
      <li>Overall confidence: ${escapeHtml(safe(validation.overall_confidence))}</li>
      ${validation.summary ? `<li>Summary: ${escapeHtml(validation.summary)}</li>` : ''}
    </ul>`
    const checks = validation.checks ?? []
    if (checks.length > 0) {
      html += '<h3>Key Checks</h3><ol>'
      checks.slice(0, 12).forEach(chk => {
        html += `<li><strong>${escapeHtml(safe(chk.check_name))}</strong> [${escapeHtml(safe(chk.status))}]${chk.details ? ` - ${escapeHtml(chk.details)}` : ''}</li>`
      })
      html += '</ol>'
    }
  } else {
    html += '<p>Validation unavailable.</p>'
  }

  html += '<h2>Risk & Cost</h2>'
  if (cost?.aggregate) {
    html += `<ul>
      <li>Total risk exposure: ${escapeHtml(usd(cost.aggregate.total_risk_exposure_usd))}</li>
      <li>Patching downtime cost: ${escapeHtml(usd(cost.aggregate.total_patching_downtime_cost_usd))}</li>
      <li>Early patch savings: ${escapeHtml(usd(cost.aggregate.total_early_patch_savings_usd))}</li>
      <li>Net benefit: ${escapeHtml(usd(cost.aggregate.net_benefit_of_patching_usd))}</li>
      <li>ROI: ${escapeHtml(safe(cost.aggregate.roi_percentage))}%</li>
      ${cost.executive_summary ? `<li>Executive summary: ${escapeHtml(cost.executive_summary)}</li>` : ''}
    </ul>`
  } else {
    html += '<p>Cost analysis unavailable.</p>'
  }

  html += '<h2>Priority Ranking</h2>'
  if (rankings.length > 0) {
    html += '<ol>'
    rankings.slice(0, 20).forEach(item => {
      html += `<li>${escapeHtml(safe(item.title || item.vuln_id))} [${escapeHtml(safe(item.risk_level))} | ${escapeHtml(safe(item.urgency))}]${item.justification ? `<br/>Reason: ${escapeHtml(item.justification)}` : ''}</li>`
    })
    html += '</ol>'
  } else {
    html += '<p>Priority ranking unavailable.</p>'
  }

  html += '<h2>Remediation Plan</h2>'
  if (strategies.length > 0) {
    strategies.forEach((strat, si) => {
      html += `<h3>${si + 1}. ${escapeHtml(safe(strat.title || strat.vuln_id))}</h3><ul>`
      strat.approaches.slice(0, 3).forEach(appr => {
        html += `<li><strong>${escapeHtml(safe(appr.approach_name))}</strong> [${escapeHtml(safe(appr.approach_type))}]`
        if (appr.description) html += `<br/>Summary: ${escapeHtml(appr.description)}`
        if (appr.estimated_effort_hours !== undefined) html += `<br/>Effort: ${escapeHtml(safe(appr.estimated_effort_hours))}h`
        if (appr.effectiveness_score !== undefined) html += `<br/>Effectiveness: ${escapeHtml(safe(appr.effectiveness_score))}/10`
        if (appr.future_proofing_score !== undefined) html += `<br/>Future-proofing: ${escapeHtml(safe(appr.future_proofing_score))}/10`
        html += '</li>'
      })
      html += '</ul>'
    })
  } else {
    html += '<p>Remediation strategies unavailable.</p>'
  }

  html += '<h2>Research Insights</h2>'
  const researched = research?.strategies ?? []
  if (researched.length > 0) {
    html += '<ol>'
    researched.slice(0, 10).forEach(item => {
      const approach = item.research?.[0]
      html += `<li>${escapeHtml(safe(item.title || item.vuln_id))}`
      if (approach?.confidence_level) html += `<br/>Confidence: ${escapeHtml(approach.confidence_level)}`
      if (approach?.documented_benefits?.[0]?.benefit) html += `<br/>Benefit: ${escapeHtml(approach.documented_benefits[0].benefit)}`
      if (approach?.known_side_effects?.[0]?.effect) html += `<br/>Side effect: ${escapeHtml(approach.known_side_effects[0].effect)}`
      html += '</li>'
    })
    html += '</ol>'
  } else {
    html += '<p>No grounded research findings available.</p>'
  }

  html += '<p class="muted">This report was generated from the Vuln-Agent dashboard output.</p>'
  return docShell('Vulnerability Analysis Report', html)
}

function buildDashboardDocHtml(result: WorkflowResult): string {
  const now = new Date().toISOString()
  const analysis = result.analysis
  const validation = result.validation
  const cost = result.cost_analysis
  const remediation = result.remediation
  const research = result.remediation_research
  const analyzed = result.normalized_data ?? []

  let html = `<h1>Vuln-Agent Dashboard Export</h1><div class="muted">Generated: ${escapeHtml(now)}</div>`

  html += '<h2>Analysis Snapshot</h2>'
  html += `<pre>${escapeHtml(JSON.stringify(analysis ?? {}, null, 2))}</pre>`

  html += '<h2>Validation Snapshot</h2>'
  html += `<pre>${escapeHtml(JSON.stringify(validation ?? {}, null, 2))}</pre>`

  html += '<h2>Cost Snapshot</h2>'
  html += `<pre>${escapeHtml(JSON.stringify(cost ?? {}, null, 2))}</pre>`

  html += '<h2>Remediation Snapshot</h2>'
  html += `<pre>${escapeHtml(JSON.stringify(remediation ?? {}, null, 2))}</pre>`

  html += '<h2>Research Snapshot</h2>'
  html += `<pre>${escapeHtml(JSON.stringify(research ?? {}, null, 2))}</pre>`

  html += '<h2 class="page-break">Analyzed Input Data (Normalized)</h2>'
  html += `<div class="muted">Records: ${escapeHtml(String(analyzed.length))}</div>`
  html += `<pre>${escapeHtml(JSON.stringify(analyzed, null, 2))}</pre>`

  return docShell('Vuln-Agent Dashboard Export', html)
}

export function downloadReportDoc(result: WorkflowResult) {
  downloadDoc('vuln-agent-report', buildReportDocHtml(result))
}

export function downloadDashboardDoc(result: WorkflowResult) {
  downloadDoc('vuln-agent-dashboard', buildDashboardDocHtml(result))
}
