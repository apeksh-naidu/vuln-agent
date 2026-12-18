import type { AnalysisResult } from '../../types'

interface Props { analysis: AnalysisResult }

export function Impact({ analysis }: Props) {
  const impact = analysis.impact_assessment
  if (!impact) return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No impact assessment available.</p>

  const blocks = [
    { label: 'Production Impact', value: impact.production_impact },
    { label: 'Risk If Unpatched', value: impact.risk_if_unpatched },
    { label: 'Attack Surface Reduction', value: impact.attack_surface_reduction },
  ]

  return (
    <div>
      {blocks.map(b => (
        <div className="impact-block" key={b.label}>
          <div className="impact-label">{b.label}</div>
          <div className="impact-text">{b.value ?? '—'}</div>
        </div>
      ))}
    </div>
  )
}
