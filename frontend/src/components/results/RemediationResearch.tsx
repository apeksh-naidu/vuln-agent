import type { RemediationResearchResult } from '../../types'

interface Props { research: RemediationResearchResult }

const SEVERITY_CLASS: Record<string, string> = {
  low: 'badge-conservative',
  medium: 'badge-balanced',
  high: 'badge-innovative',
}

const CONFIDENCE_ICON: Record<string, string> = {
  high: '●●●',
  medium: '●●○',
  low: '●○○',
}

export function RemediationResearch({ research }: Props) {
  const strategies = research.strategies ?? []

  if (!strategies.length) {
    return <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>No historical research data available.</p>
  }

  return (
    <div className="research-results">
      {strategies.map((strat, si) => (
        <div className="strategy" key={si}>
          <div className="strategy-title">{strat.title ?? strat.vuln_id ?? `Vulnerability ${si + 1}`}</div>

          {(strat.research ?? []).map((r, ri) => (
            <div className="approach research-approach" key={ri}>
              <div className="approach-header">
                <span className="approach-name">{r.approach_name}</span>
                {r.confidence_level && (
                  <span className="badge badge-confidence" title={`Confidence: ${r.confidence_level}`}>
                    {CONFIDENCE_ICON[r.confidence_level] ?? '○○○'} {r.confidence_level}
                  </span>
                )}
              </div>

              {/* Prior Applications */}
              {r.prior_applications && r.prior_applications.length > 0 && (
                <div className="research-section">
                  <div className="research-section-title">Prior Applications</div>
                  {r.prior_applications.map((pa, i) => (
                    <div className="research-item" key={i}>
                      <div className="research-item-context">{pa.context}</div>
                      <div className="research-item-outcome">
                        <strong>Outcome:</strong> {pa.outcome}
                      </div>
                      {pa.source && (
                        <div className="research-item-source">Source: {pa.source}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Side Effects */}
              {r.known_side_effects && r.known_side_effects.length > 0 && (
                <div className="research-section">
                  <div className="research-section-title">Known Side Effects</div>
                  {r.known_side_effects.map((se, i) => (
                    <div className="research-item side-effect" key={i}>
                      <span className={`badge ${SEVERITY_CLASS[se.severity] ?? ''}`}>{se.severity}</span>
                      <span className="side-effect-text">{se.effect}</span>
                      {se.mitigation && (
                        <div className="research-item-mitigation">
                          <strong>Mitigation:</strong> {se.mitigation}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Documented Benefits */}
              {r.documented_benefits && r.documented_benefits.length > 0 && (
                <div className="research-section">
                  <div className="research-section-title">Documented Benefits</div>
                  {r.documented_benefits.map((b, i) => (
                    <div className="research-item benefit" key={i}>
                      <div className="benefit-text">✓ {b.benefit}</div>
                      {b.evidence && (
                        <div className="research-item-evidence">{b.evidence}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Empty state for individual approach */}
              {(!r.prior_applications || r.prior_applications.length === 0) &&
               (!r.known_side_effects || r.known_side_effects.length === 0) &&
               (!r.documented_benefits || r.documented_benefits.length === 0) && (
                <p style={{ color: 'var(--text-muted)', fontSize: 11, margin: '4px 0' }}>
                  No historical data found for this approach.
                </p>
              )}
            </div>
          ))}
        </div>
      ))}
    </div>
  )
}
