import type { PipelineStage } from '../types'

/** Maps raw stage strings from the SSE stream to the 8 pipeline steps. */
export const STAGE_ORDER: PipelineStage[] = [
  'sanitizing',
  'normalizing',
  'analyzing',
  'validating',
  'cost_analyzing',
  'generating_remediation',
  'deep_searching',
  'awaiting_human',
]

export const STAGE_LABELS: Record<PipelineStage, string> = {
  sanitizing: 'Sanitize',
  normalizing: 'Normalize',
  analyzing: 'Analyze',
  validating: 'Validate',
  cost_analyzing: 'Cost',
  generating_remediation: 'Remediate',
  deep_searching: 'Research',
  awaiting_human: 'Review',
}

const RAW_TO_STAGE: Record<string, PipelineStage | 'complete' | 'error'> = {
  starting: 'sanitizing',
  sanitizing: 'sanitizing',
  sanitized: 'sanitizing',
  normalizing: 'normalizing',
  normalized: 'normalizing',
  analyzing: 'analyzing',
  analysis_complete: 'analyzing',
  reanalyzing: 'analyzing',
  reanalysis_complete: 'analyzing',
  validating: 'validating',
  validation_complete: 'validating',
  escalation: 'validating',
  cost_analyzing: 'cost_analyzing',
  cost_analysis_complete: 'cost_analyzing',
  generating_remediation: 'generating_remediation',
  remediation_complete: 'generating_remediation',
  deep_searching: 'deep_searching',
  deep_search_complete: 'deep_searching',
  awaiting_human: 'awaiting_human',
  human_decided: 'awaiting_human',
  complete: 'complete',
  error: 'error',
  idle: 'sanitizing',
}

export function resolveStage(raw: string): PipelineStage | 'complete' | 'error' | null {
  return RAW_TO_STAGE[raw] ?? null
}
