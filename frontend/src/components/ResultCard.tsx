import { useState, type ReactNode } from 'react'

const ChevronIcon = () => (
  <svg className="card-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
    <polyline points="6 9 12 15 18 9" />
  </svg>
)

interface ResultCardProps {
  title: string
  icon: ReactNode
  colorClass: string
  children: ReactNode
  defaultOpen?: boolean
}

export function ResultCard({ title, icon, colorClass, children, defaultOpen = true }: ResultCardProps) {
  const [open, setOpen] = useState(defaultOpen)

  return (
    <div className={`result-card ${open ? 'card-expanded' : ''} ${colorClass}`}>
      <div className="card-header" onClick={() => setOpen(o => !o)}>
        <span className="card-icon">{icon}</span>
        <span className="card-title">{title}</span>
        <ChevronIcon />
      </div>
      {open && <div className="card-body">{children}</div>}
    </div>
  )
}
