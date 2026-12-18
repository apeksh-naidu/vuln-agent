import { useState, useEffect, useRef, useCallback } from 'react'
import type { SSEStatus, LogEntry, WorkflowResult, PipelineStage, StageStatus } from '../types'
import { resolveStage, STAGE_ORDER } from '../utils/stageMap'
import { nowTime } from '../utils/format'
import { apiUrl } from '../utils/api'

export type PipelineState = Record<PipelineStage, StageStatus>

// Transparency data captured from SSE detail payloads
export interface NormDiffEntry {
  title: string
  extracted: { field: string; value: string }[]
  dropped: { field: string; value: string }[]
  computed: { field: string; value: string }[]
}

export interface StageData {
  normalizing?: {
    count: number
    total: number
    preview: {
      id: string; title: string; severity: string; cvss_v3_score: number
      cves: string[]; hostname: string; os: string; source: string
    }[]
    diff?: NormDiffEntry[]
  }
  analyzing?: {
    summary?: Record<string, unknown>
    priority_ranking?: { rank: number; title?: string; risk_level: string; urgency: string; justification?: string }[]
    impact_assessment?: Record<string, unknown>
    model?: string
  }
  validating?: {
    status: string
    confidence: number | string
    checks?: { check_name: string; status: string; details?: string }[]
    summary?: string
    model?: string
  }
}

export interface SSEState {
  pipelineState: PipelineState
  logs: LogEntry[]
  result: WorkflowResult | null
  error: string | null
  isRunning: boolean
  currentStage: string
  stageData: StageData
}

const initialPipeline: PipelineState = {
  sanitizing: 'pending',
  normalizing: 'pending',
  analyzing: 'pending',
  validating: 'pending',
  cost_analyzing: 'pending',
  generating_remediation: 'pending',
  deep_searching: 'pending',
  awaiting_human: 'pending',
}

function buildPipelineState(activeStage: PipelineStage | 'complete' | 'error'): PipelineState {
  const state = { ...initialPipeline }
  const idx = STAGE_ORDER.indexOf(activeStage as PipelineStage)

  if (activeStage === 'complete') {
    STAGE_ORDER.forEach(s => (state[s] = 'completed'))
    return state
  }

  STAGE_ORDER.forEach((s, i) => {
    if (i < idx) state[s] = 'completed'
    else if (i === idx) state[s] = activeStage === 'error' ? 'error' : 'running'
    else state[s] = 'pending'
  })
  return state
}

export function useSSE(): SSEState & {
  addLog: (msg: string, type?: LogEntry['type']) => void
  resetBoards: () => void
} {
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [result, setResult] = useState<WorkflowResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [isRunning, setIsRunning] = useState(false)
  const [currentStage, setCurrentStage] = useState<string>('idle')
  const [pipelineState, setPipelineState] = useState<PipelineState>(initialPipeline)
  const [stageData, setStageData] = useState<StageData>({})
  const esRef = useRef<EventSource | null>(null)

  const addLog = useCallback((message: string, type: LogEntry['type'] = 'info') => {
    setLogs(prev => {
      const next = [...prev, { time: nowTime(), message, type }]
      return next.length > 80 ? next.slice(next.length - 80) : next
    })
  }, [])

  const resetBoards = useCallback(() => {
    setLogs([])
    setResult(null)
    setError(null)
    setStageData({})
    setPipelineState(initialPipeline)
    setCurrentStage('idle')
  }, [])

  useEffect(() => {
    function connect() {
      const es = new EventSource(apiUrl('/api/stream'))
      esRef.current = es

      es.onmessage = (ev) => {
        let data: SSEStatus
        try { data = JSON.parse(ev.data) } catch { return }

        const raw = data.stage
        setCurrentStage(raw)

        const resolved = resolveStage(raw)

        // Capture transparency data from detail payloads
        const details = data.details
        if (details) {
          if (raw === 'normalized') {
            setStageData(prev => ({ ...prev, normalizing: details as StageData['normalizing'] }))
          } else if (raw === 'analysis_complete' || raw === 'reanalysis_complete') {
            setStageData(prev => ({ ...prev, analyzing: details as StageData['analyzing'] }))
          } else if (raw === 'validation_complete') {
            setStageData(prev => ({ ...prev, validating: details as StageData['validating'] }))
          }
        }

        if (raw === 'complete') {
          setIsRunning(false)
          setPipelineState(buildPipelineState('complete'))
          if (data.result) setResult(data.result)
          addLog('Workflow complete', 'success')
        } else if (raw === 'cancelled') {
          setIsRunning(false)
          addLog('Analysis cancelled.', 'info')
        } else if (raw === 'error') {
          setIsRunning(false)
          setError(data.error ?? data.message)
          addLog(`Error: ${data.message}`, 'error')
        } else if (raw === 'idle') {
          // no-op
        } else {
          setIsRunning(true)
          setError(null)
          if (resolved && resolved !== 'complete' && resolved !== 'error') {
            setPipelineState(buildPipelineState(resolved))
          }
          const logType: LogEntry['type'] =
            raw.includes('complete') || raw.includes('sanitized') ? 'success' : 'info'
          addLog(data.message, logType)
        }
      }

      es.onerror = () => {
        es.close()
        setTimeout(connect, 3000)
      }
    }

    connect()
    return () => { esRef.current?.close() }
  }, [addLog])

  return { pipelineState, logs, result, error, isRunning, currentStage, stageData, addLog, resetBoards }
}
