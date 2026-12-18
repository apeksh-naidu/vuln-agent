import type { ValidationResult } from '../../types'

interface Props { validation: ValidationResult }

export function Validation({ validation }: Props) {
  const status = validation.validation_status ?? 'unknown'
  const confidence =
    typeof validation.overall_confidence === 'number'
      ? `${(validation.overall_confidence * 100).toFixed(0)}%`
      : (validation.overall_confidence ?? 'N/A')

  return (
    <div>
      <p style={{ marginBottom: 10 }}>
        <span className={`badge badge-${status}`}>{status.toUpperCase()}</span>{' '}
        <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 6 }}>
          Confidence: <strong>{confidence}</strong>
        </span>
      </p>
      {validation.summary && (
        <p style={{ fontSize: 11, color: 'var(--text-secondary)', marginBottom: 12, lineHeight: 1.6 }}>
          {validation.summary}
        </p>
      )}
      {validation.checks && validation.checks.length > 0 && (
        <table className="data-table">
          <thead>
            <tr>
              <th>Check</th>
              <th>Status</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {validation.checks.map((chk, i) => (
              <tr key={i}>
                <td>{chk.check_name}</td>
                <td><span className={`badge badge-${chk.status}`}>{chk.status.toUpperCase()}</span></td>
                <td style={{ color: 'var(--text-muted)' }}>{chk.details ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
