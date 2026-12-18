// ── Type definitions mirroring the Python AgentState dict ─────────────

export interface VulnSummary {
  total_vulnerabilities: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  assets_affected: number
  exploitable_count: number
}

export interface PriorityItem {
  rank: number
  vuln_id?: string
  title?: string
  risk_level: string
  urgency: string
  justification?: string
}

export interface ImpactAssessment {
  production_impact: string
  risk_if_unpatched: string
  attack_surface_reduction: string
}

export interface RemediationPlanItem {
  vuln_id?: string
  title?: string
  affected_asset?: string
  current_version?: string
  target_version?: string
  patch_steps?: string[]
  estimated_downtime_minutes?: number
  rollback_plan?: string
  dependencies?: string[]
}

export interface AnalysisResult {
  summary?: VulnSummary
  priority_ranking?: PriorityItem[]
  impact_assessment?: ImpactAssessment
  remediation_plan?: RemediationPlanItem[]
}

export interface ValidationCheck {
  check_name: string
  status: 'pass' | 'fail' | 'warning' | string
  details?: string
}

export interface ValidationResult {
  validation_status: 'passed' | 'failed' | 'unknown'
  overall_confidence: number | string
  checks?: ValidationCheck[]
  summary?: string
}

export interface PerVulnCost {
  title?: string
  vuln_id?: string
  risk_assessment?: {
    risk_exposure_usd: number
    exploitation_likelihood: number
    potential_financial_impact_usd: number
  }
  production_impact?: {
    estimated_downtime_hours: number
    downtime_cost_per_hour_usd: number
    total_downtime_cost_usd: number
  }
  breach_risk?: {
    probability_if_unpatched_30d: number
    estimated_breach_cost_usd: number
    regulatory_fine_risk_usd: number
    reputation_damage_estimate_usd: number
    total_risk_exposure_usd: number
  }
  early_patch_benefit?: {
    cost_savings_usd: number
    risk_reduction_percent: number
    recommended_patch_window: string
    justification?: string
  }
  calculation_breakdown?: {
    downtime_formula?: string
    breach_formula?: string
    risk_exposure_formula?: string
    patch_savings_formula?: string
    assumptions?: string[]
  }
}

export interface CostAggregate {
  total_risk_exposure_usd: number
  total_patching_downtime_cost_usd: number
  total_early_patch_savings_usd: number
  net_benefit_of_patching_usd: number
  roi_percentage: number
}

export interface CostAnalysisResult {
  aggregate?: CostAggregate
  per_vulnerability?: PerVulnCost[]
  cost_model?: { industry: string; avg_downtime_cost_per_hour: number }
  executive_summary?: string
}

export interface RemediationApproach {
  rank: number
  approach_name: string
  approach_type: 'conservative' | 'balanced' | 'innovative' | string
  description: string
  steps?: string[]
  tools_required?: string[]
  estimated_effort_hours?: number
  effectiveness_score?: number
  future_proofing_score?: number
}

export interface RemediationStrategy {
  title?: string
  vuln_id?: string
  approaches: RemediationApproach[]
}

export interface RemediationResult {
  strategies?: RemediationStrategy[]
}

export interface PriorApplication {
  context: string
  outcome: string
  source?: string
}

export interface SideEffect {
  effect: string
  severity: 'low' | 'medium' | 'high' | string
  mitigation?: string
}

export interface DocumentedBenefit {
  benefit: string
  evidence?: string
}

export interface ApproachResearch {
  approach_name: string
  prior_applications?: PriorApplication[]
  known_side_effects?: SideEffect[]
  documented_benefits?: DocumentedBenefit[]
  confidence_level?: 'high' | 'medium' | 'low' | string
}

export interface StrategyResearch {
  vuln_id?: string
  title?: string
  research?: ApproachResearch[]
}

export interface RemediationResearchResult {
  strategies?: StrategyResearch[]
}

export interface WorkflowResult {
  normalized_data?: Record<string, unknown>[]
  analysis?: AnalysisResult
  validation?: ValidationResult
  cost_analysis?: CostAnalysisResult
  remediation?: RemediationResult
  remediation_research?: RemediationResearchResult
}

export interface SSEStatus {
  stage: string
  message: string
  run_id?: string
  error?: string | null
  result?: WorkflowResult
  timestamp?: string
  details?: Record<string, unknown>
}

export interface HistoryEntry {
  run_id: string
  timestamp: string
  vulnerabilities_count: number
  validation_status: string
  error?: string | null
  summary?: Partial<VulnSummary>
}

export type LogType = 'info' | 'success' | 'error' | 'warning'

export interface LogEntry {
  time: string
  message: string
  type: LogType
}

export type PipelineStage =
  | 'sanitizing'
  | 'normalizing'
  | 'analyzing'
  | 'validating'
  | 'cost_analyzing'
  | 'generating_remediation'
  | 'deep_searching'
  | 'awaiting_human'

export type StageStatus = 'pending' | 'running' | 'completed' | 'error'
