import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import RiskBadge from '../components/RiskBadge'
import EmptyState from '../components/EmptyState'
import Pagination from '../components/Pagination'
import EvidenceTable from '../components/EvidenceTable'
import ChatMessage from '../components/ChatMessage'
import Timeline from '../components/Timeline'
import KeyValuePanel from '../components/KeyValuePanel'
import RiskEvidenceList from '../components/RiskEvidenceList'

const XSS = '<img src=x onerror=alert(1)>'

describe('RiskBadge', () => {
  it('always shows a text label with the colour', () => {
    render(<RiskBadge level="Critical" score={100} showScore />)
    expect(screen.getByText('Critical')).toBeInTheDocument()
    expect(screen.getByText('100')).toBeInTheDocument()
  })

  it('renders null as Unassessed', () => {
    render(<RiskBadge level={null} />)
    expect(screen.getByText('Unassessed')).toBeInTheDocument()
  })
})

describe('EmptyState', () => {
  it('renders title and message', () => {
    render(<EmptyState title="Nothing here" message="Run the pipeline" />)
    expect(screen.getByRole('status')).toHaveTextContent('Nothing here')
  })
})

describe('Pagination', () => {
  it('moves by page size and disables at the edges', async () => {
    const onChange = vi.fn()
    render(<Pagination total={120} limit={50} offset={0} onChange={onChange} />)
    expect(screen.getByLabelText('Previous page')).toBeDisabled()
    await userEvent.click(screen.getByLabelText('Next page'))
    expect(onChange).toHaveBeenCalledWith(50)
  })
})

describe('untrusted strings', () => {
  it('EvidenceTable renders unknown keys and HTML-looking values as text', () => {
    const { container } = render(
      <MemoryRouter>
        <EvidenceTable evidence={[{ session_id: 'abc', weird_field: XSS, risk_level: 'High' }]} />
      </MemoryRouter>,
    )
    expect(screen.getByText(XSS)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('Weird field')).toBeInTheDocument()
  })

  it('ChatMessage renders the answer as plain text', () => {
    const { container } = render(
      <MemoryRouter>
        <ChatMessage entry={{ id: '1', role: 'assistant', text: XSS, time: '2026-11-28T00:00:00Z', evidence: [] }} />
      </MemoryRouter>,
    )
    expect(screen.getByText(XSS)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })

  it('Timeline shows commands literally and distinguishes SSH from HTTP items', () => {
    const { container } = render(
      <Timeline
        items={[
          { event_id: 1, sequence_number: 1, event_time: '2026-11-28T00:00:00Z', stage: 'File discovery', description: 'cmd', event_type: 'cowrie.command.input', username: null, command: XSS },
          { event_key: 'k', event_time: '2026-11-28T00:00:01Z', event_type: 'http.decoy.accessed', details: { filename: 'server_config.txt' } },
        ]}
      />,
    )
    expect(screen.getByText(XSS, { exact: false })).toBeInTheDocument()
    expect(screen.getByText('File discovery')).toBeInTheDocument()
    expect(screen.getByText(/Filename: server_config.txt/)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })
})

describe('KeyValuePanel', () => {
  it('distinguishes zero from missing', () => {
    render(<KeyValuePanel items={[{ label: 'Failed logins', value: 0 }, { label: 'MAC', value: null }]} />)
    expect(screen.getByText('0')).toBeInTheDocument()
    expect(screen.getByText('Not available')).toBeInTheDocument()
  })
})

describe('RiskEvidenceList', () => {
  it('lists each rule with its points and evidence as plain text', () => {
    const { container } = render(
      <RiskEvidenceList
        evidence={[{ rule: 'tool_download', title: 'Attempt to download tools', points: 25, evidence: [`10:02 $ wget ${XSS}`] }]}
      />,
    )
    expect(screen.getByText('Attempt to download tools')).toBeInTheDocument()
    expect(screen.getByText('+25')).toBeInTheDocument()
    expect(screen.getByText(`10:02 $ wget ${XSS}`)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })

  it('explains when no evidence is stored', () => {
    render(<RiskEvidenceList evidence={null} />)
    expect(screen.getByText(/No per-rule evidence stored/)).toBeInTheDocument()
  })
})
