import { useState, useRef } from 'react'
import type { LogEntry } from '../types'
import { apiUrl } from '../utils/api'

interface ControlBarProps {
  onRun: (data: string, models: { analysisModel: string; validationModel: string }) => void
  onCancel: () => void
  onClear: () => void
  isRunning: boolean
  addLog: (msg: string, type?: LogEntry['type']) => void
}

type ModelOption = { value: string; label: string }
type ModelGroup = { label: string; options: ModelOption[] }

const MODEL_GROUPS: ModelGroup[] = [
  {
    label: 'Gemini & Deep Research',
    options: [
      { value: 'gemini-2.5-flash-lite', label: 'Gemini 2.5 Flash Lite' },
      { value: 'gemini-2.5-flash', label: 'Gemini 2.5 Flash' },
      { value: 'gemini-2.5-pro', label: 'Gemini 2.5 Pro' },
      { value: 'gemini-3-flash-preview', label: 'Gemini 3 Flash (Preview)' },
      { value: 'gemini-3-pro-preview', label: 'Gemini 3 Pro (Preview)' },
      { value: 'deep-research-preview-04-2026', label: 'Deep Research (Preview Apr 2026)' },
    ],
  },
  {
    label: 'Gemma Alternatives',
    options: [
      { value: 'gemma-3-1b-it', label: 'Gemma 3 1B Instruct' },
      { value: 'gemma-3-4b-it', label: 'Gemma 3 4B Instruct' },
      { value: 'gemma-3-12b-it', label: 'Gemma 3 12B Instruct' },
      { value: 'gemma-3-27b-it', label: 'Gemma 3 27B Instruct' },
      { value: 'gemma-3n-e2b-it', label: 'Gemma 3N E2B Instruct' },
      { value: 'gemma-3n-e4b-it', label: 'Gemma 3N E4B Instruct' },
      { value: 'gemma-4-26b-a4b-it', label: 'Gemma 4 26B A4B Instruct' },
      { value: 'gemma-4-31b-it', label: 'Gemma 4 31B Instruct' },
    ],
  },
]

const ALLOWED_MODELS = new Set(MODEL_GROUPS.flatMap(group => group.options.map(option => option.value)))

const ANALYSIS_MODEL_KEY = 'analysisModel'
const VALIDATION_MODEL_KEY = 'validationModel'
const DEFAULT_ANALYSIS_MODEL = 'gemini-2.5-pro'
const DEFAULT_VALIDATION_MODEL = 'gemini-2.5-flash-lite'

function getStoredModel(key: string, fallback: string): string {
  try {
    const value = localStorage.getItem(key)
    return value && ALLOWED_MODELS.has(value) ? value : fallback
  } catch {
    return fallback
  }
}

function persistModel(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    // Ignore storage failures (private mode, disabled storage, etc.)
  }
}

export function ControlBar({ onRun, onCancel, onClear, isRunning, addLog }: ControlBarProps) {
  const [value, setValue] = useState('')
  const [uploadName, setUploadName] = useState('')
  const [isUploading, setIsUploading] = useState(false)
  const [analysisModel, setAnalysisModel] = useState(
    () => getStoredModel(ANALYSIS_MODEL_KEY, DEFAULT_ANALYSIS_MODEL),
  )
  const [validationModel, setValidationModel] = useState(
    () => getStoredModel(VALIDATION_MODEL_KEY, DEFAULT_VALIDATION_MODEL),
  )
  const textRef = useRef<HTMLTextAreaElement>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  function handleRun() {
    const trimmed = value.trim()
    if (!trimmed) return
    onRun(trimmed, { analysisModel, validationModel })
  }

  function handleClear() {
    setValue('')
    setUploadName('')
    if (fileRef.current) fileRef.current.value = ''
    onClear()
  }

  async function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    if (!file) return
    setUploadName(file.name)
    setIsUploading(true)
    addLog(`Uploading '${file.name}'…`, 'info')

    const form = new FormData()
    form.append('file', file)
    form.append('analysis_model', analysisModel)
    form.append('validation_model', validationModel)

    try {
      const res = await fetch(apiUrl('/api/upload'), { method: 'POST', body: form })
      const data = await res.json()
      if (!res.ok) {
        addLog(`Upload failed: ${data.detail ?? 'Unknown error'}`, 'error')
        setUploadName('')
      } else {
        addLog(
          `File parsed — ${data.rows_parsed} rows (run: ${data.run_id?.substring(0, 8)})`,
          'success',
        )
      }
    } catch {
      addLog('Network error — is the API server running?', 'error')
      setUploadName('')
    } finally {
      setIsUploading(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  const busy = isRunning || isUploading

  return (
    <div className="control-bar">
      <textarea
        ref={textRef}
        value={value}
        onChange={e => setValue(e.target.value)}
        placeholder='Paste your Tenable / Qualys JSON here, e.g. [{"plugin_name": "OpenSSL ...", ...}]'
        rows={8}
        disabled={busy}
      />
      <div className="model-row">
        <div className="model-field">
          <label className="model-label">Analysis model</label>
          <select
            className="model-select"
            value={analysisModel}
            disabled={busy}
            onChange={(e) => {
              setAnalysisModel(e.target.value)
              persistModel(ANALYSIS_MODEL_KEY, e.target.value)
            }}
          >
            {MODEL_GROUPS.map(group => (
              <optgroup key={group.label} label={group.label}>
                {group.options.map(opt => (
                  <option key={`${group.label}-${opt.value}`} value={opt.value}>{opt.label}</option>
                ))}
              </optgroup>
            ))}
          </select>
        </div>
        <div className="model-field">
          <label className="model-label">Validation model</label>
          <select
            className="model-select"
            value={validationModel}
            disabled={busy}
            onChange={(e) => {
              setValidationModel(e.target.value)
              persistModel(VALIDATION_MODEL_KEY, e.target.value)
            }}
          >
            {MODEL_GROUPS.map(group => (
              <optgroup key={group.label} label={group.label}>
                {group.options.map(opt => (
                  <option key={`${group.label}-${opt.value}`} value={opt.value}>{opt.label}</option>
                ))}
              </optgroup>
            ))}
          </select>
        </div>
      </div>
      <div className="control-row">
        <button className="btn btn-primary" onClick={handleRun} disabled={busy || !value.trim()}>
          {isRunning && <span className="btn-spinner" />}
          {isRunning ? 'Running…' : 'Run Analysis'}
        </button>

        {isRunning && (
          <button className="btn btn-danger" onClick={onCancel}>
            ■ Stop
          </button>
        )}

        <label className={`btn btn-secondary upload-label${busy ? ' disabled' : ''}`}>
          {isUploading && <span className="btn-spinner" />}
          {isUploading ? 'Uploading…' : uploadName ? `✓ ${uploadName}` : '⬆ Upload CSV / Excel'}
          <input
            ref={fileRef}
            type="file"
            accept=".csv,.xlsx,.xls"
            style={{ display: 'none' }}
            disabled={busy}
            onChange={handleFileChange}
          />
        </label>

        <button className="btn btn-secondary" onClick={handleClear} disabled={busy}>
          Clear
        </button>
      </div>
    </div>
  )
}
