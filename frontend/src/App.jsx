import { useEffect, useState } from 'react'
import './App.css'

const API = import.meta.env.VITE_API_URL || 'http://localhost:8000'
const MAX_FILE_SIZE = 5 * 1024 * 1024

const classificationLabels = {
  phishing: 'Potential phishing detected',
  scam: 'Potential scam detected',
  suspicious_claim: 'Suspicious claim detected',
  legitimate: 'No significant warning detected',
  inconclusive: 'Inconclusive assessment'
}

const classificationDescriptions = {
  phishing:
    'This content contains warning indicators commonly linked to attempts to steal credentials, OTPs, or account access.',
  scam:
    'This content contains warning indicators linked to deceptive financial requests or fraudulent activity.',
  suspicious_claim:
    'This content contains a claim that should be verified independently before acting on it.',
  legitimate:
    'No major configured warning indicators were found. Continue to verify unfamiliar senders independently.',
  inconclusive:
    'There was not enough clear signal in the submitted content to classify it with high certainty.'
}

const safeArray = value => (Array.isArray(value) ? value : [])

const titleCase = value =>
  String(value || '')
    .replaceAll('_', ' ')
    .replace(/\b\w/g, char => char.toUpperCase())

const formatValue = value => {
  if (value === null || value === undefined || value === '') return 'Not available'
  if (typeof value === 'boolean') return value ? 'Yes' : 'No'
  if (typeof value === 'object') return JSON.stringify(value, null, 2)
  return String(value)
}

function RiskGauge({ score = 0, level = 'Unknown' }) {
  const target = Math.max(0, Math.min(100, Number(score) || 0))
  const [displayScore, setDisplayScore] = useState(0)

  useEffect(() => {
    let frame
    const start = performance.now()
    const duration = 950

    const tick = now => {
      const progress = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      setDisplayScore(Math.round(target * eased))
      if (progress < 1) frame = requestAnimationFrame(tick)
    }

    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [target])

  const radius = 64
  const circumference = 2 * Math.PI * radius
  const offset = circumference - (displayScore / 100) * circumference

  const levelKey = String(level).toLowerCase()
  const tone =
    levelKey === 'high' ? 'high' : levelKey === 'medium' ? 'medium' : 'low'

  return (
    <div className="gauge-panel">
      <div className="gauge-svg-wrap">
        <svg className="gauge-svg" viewBox="0 0 156 156" aria-label={`Risk score ${target} out of 100`}>
          <circle className="gauge-track" cx="78" cy="78" r={radius} />
          <circle
            className={`gauge-progress ${tone}`}
            cx="78"
            cy="78"
            r={radius}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="gauge-center">
          <strong>{displayScore}</strong>
          <span>out of 100</span>
        </div>
      </div>
      <div className="gauge-text">
        <span className="kicker">RISK LEVEL</span>
        <strong>{titleCase(level)} risk</strong>
        <p>Higher scores indicate stronger warning signals in the submission.</p>
      </div>
    </div>
  )
}

function Report({ report }) {
  const [copied, setCopied] = useState(false)

  if (!report) return null

  const classification = report.classification || 'inconclusive'
  const riskLevel = report.risk_level || 'Unknown'
  const score = Number(report.risk_score) || 0
  const signals = safeArray(report.signals)
  const evidence = safeArray(report.evidence)
  const breakdown = safeArray(report.score_breakdown)
  const uncertainty = safeArray(report.uncertainty)
  const nextSteps = safeArray(report.next_steps)
  const urlInspections = safeArray(report.url_inspections)
  const urlsDetected = safeArray(report.urls_detected)

  const toneClass =
    classification === 'phishing' || classification === 'scam'
      ? 'danger'
      : classification === 'legitimate'
        ? 'safe'
        : 'warning'

  const confidence = Number(report.confidence)
  const hasConfidence = Number.isFinite(confidence)

  const copySummary = async () => {
    const summary = [
      `VeriLens Assessment Summary`,
      `Result: ${classificationLabels[classification] || titleCase(classification)}`,
      `Risk Score: ${score}/100 (${titleCase(riskLevel)} risk)`,
      `Confidence: ${hasConfidence ? `${confidence}%` : 'N/A'}`,
      `Signals Detected: ${signals.length}`
    ].join('\n')

    try {
      await navigator.clipboard.writeText(summary)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      // Clipboard unavailable
    }
  }

  return (
    <section className="report-section animate-in" id="analysis-report">
      <div className="container">
        <div className="section-header">
          <div>
            <span className="kicker">02 / ANALYSIS REPORT</span>
            <h2>Trust assessment</h2>
            <p>Detailed breakdown of detected warning signs, evidence, and recommended actions.</p>
          </div>
          <span className="status-pill">
            <span className="live-dot" />
            Assessment complete
          </span>
        </div>

        <div className={`overview-card tone-${toneClass}`}>
          <div>
            <span className={`badge ${toneClass}`}>{titleCase(classification)}</span>
            <h3>{classificationLabels[classification] || titleCase(classification)}</h3>
            <p>
              {classificationDescriptions[classification] ||
                'Review the highlighted indicators and evidence below before taking action.'}
            </p>
          </div>

          <RiskGauge score={score} level={riskLevel} />
        </div>

        <div className="metrics-row">
          <div className={`metric-box accent-${toneClass}`}>
            <span className="label">Risk Score</span>
            <strong>{score}/100</strong>
            <small>Combined indicator severity</small>
          </div>
          <div className="metric-box accent-navy">
            <span className="label">Confidence</span>
            <strong>{hasConfidence ? `${confidence}%` : 'N/A'}</strong>
            <small>Assessment reliability</small>
          </div>
          <div className={`metric-box ${signals.length > 0 ? 'accent-warning' : 'accent-safe'}`}>
            <span className="label">Warning Signals</span>
            <strong>{signals.length}</strong>
            <small>Patterns flagged</small>
          </div>
          <div className="metric-box accent-navy">
            <span className="label">URLs Found</span>
            <strong>{urlsDetected.length}</strong>
            <small>Links inspected</small>
          </div>
        </div>

        <div className="report-grid">
          <div className="card">
            <div className="card-header">
              <div>
                <span className="kicker">01 / WARNING SIGNALS</span>
                <h3>What we flagged</h3>
              </div>
              <span className="count-pill">{signals.length}</span>
            </div>

            {signals.length ? (
              signals.map((signal, index) => {
                const item = typeof signal === 'string' ? { name: signal, detail: '' } : signal || {}
                const severity = String(item.severity || 'observed').toLowerCase()
                const badgeClass =
                  severity === 'high' || severity === 'critical'
                    ? 'danger'
                    : severity === 'medium'
                      ? 'warning'
                      : 'safe'

                return (
                  <div className={`signal-card ${severity}`} key={index}>
                    <div className="signal-head">
                      <strong>{item.name || item.indicator || item.type || 'Detected indicator'}</strong>
                      {item.severity && (
                        <span className={`badge ${badgeClass}`}>{titleCase(item.severity)}</span>
                      )}
                    </div>
                    {item.detail && <p>{item.detail}</p>}
                  </div>
                )
              })
            ) : (
              <div className="empty-box">No configured warning signals were triggered.</div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <span className="kicker">02 / SCORING</span>
                <h3>Score breakdown</h3>
              </div>
              <span className="count-pill">{breakdown.length}</span>
            </div>

            {breakdown.length ? (
              breakdown.map((item, index) => {
                const points = Number(item?.points) || 0
                const width = Math.min(100, Math.max(8, Math.abs(points) * 2.5))

                return (
                  <div className="breakdown-row" key={index}>
                    <div className="breakdown-head">
                      <strong>{item?.indicator || item?.name || 'Risk indicator'}</strong>
                      <span className={points < 0 ? 'pts-neg' : 'pts-pos'}>
                        {points > 0 ? '+' : ''}
                        {points} pts
                      </span>
                    </div>
                    <div className="bar-track">
                      <div
                        className={`bar-fill ${points < 0 ? 'neg' : 'pos'}`}
                        style={{ width: `${width}%` }}
                      />
                    </div>
                    <p>{item?.reason || item?.detail || 'Score adjustment applied.'}</p>
                  </div>
                )
              })
            ) : (
              <div className="empty-box">No score adjustments were recorded for this submission.</div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <span className="kicker">03 / SUPPORTING EVIDENCE</span>
                <h3>Evidence identified</h3>
              </div>
              <span className="count-pill">{evidence.length}</span>
            </div>

            {evidence.length ? (
              evidence.map((item, index) => {
                const entry = typeof item === 'string' ? { description: item } : item || {}
                return (
                  <div className="evidence-row" key={index}>
                    <span className="evidence-num">{String(index + 1).padStart(2, '0')}</span>
                    <div>
                      <strong>{entry.indicator || entry.type || entry.name || 'Evidence item'}</strong>
                      <p>
                        {entry.description ||
                          entry.detail ||
                          (typeof item === 'string' ? item : 'Supporting observation.')}
                      </p>
                    </div>
                  </div>
                )
              })
            ) : (
              <div className="empty-box">No additional evidence entries were returned.</div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <span className="kicker">04 / SUMMARY</span>
                <h3>Explanation</h3>
              </div>
            </div>

            {report.explanation ? (
              <p className="explanation-text">{report.explanation}</p>
            ) : (
              <div className="empty-box">No summary explanation provided for this submission.</div>
            )}
          </div>

          {urlInspections.length > 0 && (
            <div className="card full">
              <div className="card-header">
                <div>
                  <span className="kicker">05 / LINK INSPECTION</span>
                  <h3>URL inspection results</h3>
                </div>
                <span className="count-pill">{urlInspections.length}</span>
              </div>

              {urlInspections.map((item, index) => (
                <div className="url-item" key={index}>
                  <strong>{item.url || item.address || `URL ${index + 1}`}</strong>
                  <div className="url-meta-grid">
                    {Object.entries(item || {})
                      .filter(([key]) => !['url', 'address'].includes(key))
                      .map(([key, value]) => (
                        <div className="url-meta-box" key={key}>
                          <span>{titleCase(key)}</span>
                          <strong>{formatValue(value)}</strong>
                        </div>
                      ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {uncertainty.length > 0 && (
            <div className="card">
              <div className="card-header">
                <div>
                  <span className="kicker">06 / UNKNOWN FACTORS</span>
                  <h3>What to verify</h3>
                </div>
              </div>
              <ul className="bullet-list">
                {uncertainty.map((item, index) => (
                  <li key={index}>{typeof item === 'string' ? item : formatValue(item)}</li>
                ))}
              </ul>
            </div>
          )}

          <div className={`card ${uncertainty.length === 0 ? 'full' : ''}`}>
            <div className="card-header">
              <div>
                <span className="kicker">07 / ACTION PLAN</span>
                <h3>Recommended next steps</h3>
              </div>
            </div>
            {nextSteps.length ? (
              <ol className="steps-list">
                {nextSteps.map((item, index) => (
                  <li key={index}>
                    <span className="step-badge">{String(index + 1).padStart(2, '0')}</span>
                    <div>{typeof item === 'string' ? item : formatValue(item)}</div>
                  </li>
                ))}
              </ol>
            ) : (
              <div className="empty-box">Verify the sender through official channels before responding.</div>
            )}
          </div>
        </div>

        <div className="report-actions-bar">
          <span>VERILENS REPORT</span>
          <div className="action-btns">
            <button type="button" className="btn-secondary" onClick={copySummary}>
              {copied ? 'Copied' : 'Copy summary'}
            </button>
            <button type="button" className="btn-secondary" onClick={() => window.print()}>
              Print report
            </button>
          </div>
        </div>
      </div>
    </section>
  )
}

export default function App() {
  const [mode, setMode] = useState('text')
  const [text, setText] = useState('')
  const [url, setUrl] = useState('')
  const [file, setFile] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [report, setReport] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  function changeMode(newMode) {
    setMode(newMode)
    setError('')
    setReport(null)
  }

  function handleFile(selected) {
    setError('')
    setReport(null)

    if (!selected) {
      setFile(null)
      return
    }

    if (selected.size > MAX_FILE_SIZE) {
      setFile(null)
      setError('The selected image exceeds the 5 MB upload limit.')
      return
    }

    setFile(selected)
  }

  function chooseFile(event) {
    handleFile(event.target.files?.[0] || null)
    if (event.target.files?.[0]?.size > MAX_FILE_SIZE) {
      event.target.value = ''
    }
  }

  async function analyze(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setReport(null)

    try {
      let response

      if (mode === 'text') {
        response = await fetch(`${API}/api/analyze/text`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: text.trim() })
        })
      } else if (mode === 'url') {
        response = await fetch(`${API}/api/analyze/url`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: url.trim() })
        })
      } else {
        if (!file) throw new Error('Please select a screenshot first.')

        const body = new FormData()
        body.append('file', file)

        response = await fetch(`${API}/api/analyze/image`, {
          method: 'POST',
          body
        })
      }

      const raw = await response.text()
      let data

      try {
        data = raw ? JSON.parse(raw) : {}
      } catch {
        throw new Error('The server returned an unreadable response. Check the backend logs.')
      }

      if (!response.ok) {
        const detail = data.detail
        throw new Error(
          typeof detail === 'string'
            ? detail
            : detail?.message || `Analysis failed (HTTP ${response.status}).`
        )
      }

      setReport(data)

      setTimeout(() => {
        document.getElementById('analysis-report')?.scrollIntoView({
          behavior: 'smooth',
          block: 'start'
        })
      }, 120)
    } catch (err) {
      setError(
        err.message?.includes('Failed to fetch')
          ? `Unable to reach the VeriLens API at ${API}. Confirm that the backend is running.`
          : err.message || 'Could not complete the analysis.'
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="app-shell">
      <nav className="top-nav">
        <div className="container nav-inner">
          <a className="brand" href="#">
            <span className="brand-mark">
              V<span>.</span>
            </span>
            <span>VERILENS</span>
          </a>

          <div className="nav-status">
            <span className="live-dot" />
            DIGITAL TRUST INSPECTION
          </div>

          <div className="nav-links">
            <a className="nav-link" href="#how-it-works">How it works</a>
            <a className="nav-link" href="#review-workspace">Analyze</a>
          </div>
        </div>
      </nav>

      <header className="hero-wrapper">
        <div className="container hero">
          <div className="animate-in">
            <span className="kicker">
              <span className="kicker-line" />
              DIGITAL TRUST &amp; VERIFICATION
            </span>
            <h1>
              Don&apos;t just read it.
              <br />
              <span>Understand it.</span>
            </h1>
            <p className="hero-lead">
              Messages can mislead. Links can disguise their destination. VeriLens inspects text,
              URLs, and screenshots to surface risk signals and clear evidence before you act.
            </p>
            <div className="hero-cta-row">
              <a className="btn-primary" href="#review-workspace">
                Start inspection <span>↓</span>
              </a>
            </div>
          </div>

          <div className="hero-scanner" aria-hidden="true">
            <div className="scanner-ring ring-outer" />
            <div className="scanner-ring ring-mid" />
            <div className="scanner-ring ring-sweep" />
            <div className="scanner-core">
              <strong>VERIFY</strong>
              <span>ACTIVE</span>
            </div>
            <div className="scanner-pill pill-top">
              <span className="pill-dot accent" />
              Signal Detection
            </div>
            <div className="scanner-pill pill-bottom">
              <span className="pill-dot safe" />
              Evidence First
            </div>
          </div>
        </div>
      </header>

      <section className="workflow-strip" id="how-it-works">
        <div className="container workflow-grid">
          <div className="workflow-step">
            <span>01</span>
            <strong>Submit</strong>
            <p>Paste a message, link, or upload a screenshot.</p>
          </div>
          <div className="workflow-step">
            <span>02</span>
            <strong>Inspect</strong>
            <p>Scan for urgency cues, phishing patterns, and URL signals.</p>
          </div>
          <div className="workflow-step">
            <span>03</span>
            <strong>Score</strong>
            <p>Review the animated risk gauge and point breakdown.</p>
          </div>
          <div className="workflow-step">
            <span>04</span>
            <strong>Decide</strong>
            <p>Follow clear, safer next steps with confidence.</p>
          </div>
        </div>
      </section>

      <main className="workspace-section" id="review-workspace">
        <div className="container">
          <div className="section-header">
            <div>
              <span className="kicker">01 / INSPECTION WORKSPACE</span>
              <h2>What are we checking?</h2>
              <p>Select a content type below to run a structured trust inspection.</p>
            </div>
          </div>

          <div className="workspace-grid">
            <div className="panel">
              <span className="panel-label">Select input type</span>

              <div className="mode-tabs" role="tablist" aria-label="Analysis type">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'text'}
                  className={`mode-tab ${mode === 'text' ? 'active' : ''}`}
                  onClick={() => changeMode('text')}
                >
                  <span className="mode-icon">Aa</span>
                  <span>
                    <strong>Text &amp; Claims</strong>
                    <small>Messages, offers, emails</small>
                  </span>
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'url'}
                  className={`mode-tab ${mode === 'url' ? 'active' : ''}`}
                  onClick={() => changeMode('url')}
                >
                  <span className="mode-icon">↗</span>
                  <span>
                    <strong>Website URL</strong>
                    <small>Inspect a web link</small>
                  </span>
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'image'}
                  className={`mode-tab ${mode === 'image' ? 'active' : ''}`}
                  onClick={() => changeMode('image')}
                >
                  <span className="mode-icon">▧</span>
                  <span>
                    <strong>Screenshot</strong>
                    <small>Extract text from image</small>
                  </span>
                </button>
              </div>

              <form onSubmit={analyze}>
                {mode === 'text' && (
                  <div className="field-group">
                    <div className="field-top">
                      <label htmlFor="message-input">Content to inspect</label>
                      <div className="field-meta">
                        {text && (
                          <button
                            type="button"
                            className="clear-btn"
                            onClick={() => {
                              setText('')
                              setReport(null)
                            }}
                          >
                            Clear
                          </button>
                        )}
                        <span>{text.length} / 15,000</span>
                      </div>
                    </div>
                    <textarea
                      id="message-input"
                      required
                      minLength={8}
                      maxLength={15000}
                      value={text}
                      onChange={event => setText(event.target.value)}
                      placeholder="Paste the message, alert, offer, or forwarded text here..."
                    />
                    <span className="field-hint">
                      Include the full message where possible for better signal detection.
                    </span>
                  </div>
                )}

                {mode === 'url' && (
                  <div className="field-group">
                    <div className="field-top">
                      <label htmlFor="url-input">Website address</label>
                      <span className="field-meta">HTTPS recommended</span>
                    </div>
                    <div className="url-box">
                      <span>↗</span>
                      <input
                        id="url-input"
                        required
                        type="url"
                        value={url}
                        onChange={event => setUrl(event.target.value)}
                        placeholder="https://example.com"
                      />
                    </div>
                    <span className="field-hint">
                      Paste the exact link you received without opening it directly.
                    </span>
                  </div>
                )}

                {mode === 'image' && (
                  <div className="field-group">
                    <label
                      className={`dropzone ${dragging ? 'dragging' : ''}`}
                      onDragOver={e => {
                        e.preventDefault()
                        setDragging(true)
                      }}
                      onDragLeave={() => setDragging(false)}
                      onDrop={e => {
                        e.preventDefault()
                        setDragging(false)
                        handleFile(e.dataTransfer.files?.[0] || null)
                      }}
                    >
                      <input
                        type="file"
                        accept="image/png,image/jpeg,image/webp"
                        onChange={chooseFile}
                      />
                      <span className="drop-icon">＋</span>
                      <strong>{file ? file.name : 'Drop a screenshot or browse files'}</strong>
                      <span>
                        {file
                          ? `${(file.size / 1024 / 1024).toFixed(2)} MB · Ready to analyze`
                          : 'PNG, JPG, or WEBP'}
                      </span>
                      <small>Maximum file size: 5 MB</small>
                    </label>
                  </div>
                )}

                <div className="form-footer">
                  <span className="security-note">
                    Do not submit passwords, OTPs, private keys, or sensitive financial credentials.
                  </span>

                  <button
                    className="btn-primary"
                    type="submit"
                    disabled={busy || (mode === 'image' && !file)}
                  >
                    {busy ? (
                      <>
                        <span className="spinner" />
                        Inspecting...
                      </>
                    ) : (
                      <>
                        Analyze content <span>↗</span>
                      </>
                    )}
                  </button>
                </div>
              </form>

              {error && (
                <div className="alert-error" role="alert">
                  {error}
                </div>
              )}
            </div>

            <aside className="aside-panel">
              <div>
                <span className="kicker">HOW IT WORKS</span>
                <h3>From submission to insight.</h3>

                <div className="process-list">
                  <div className="process-item">
                    <span className="process-num">01</span>
                    <div>
                      <strong>Content intake</strong>
                      <small>Your text, link, or screenshot is prepared for inspection.</small>
                    </div>
                  </div>
                  <div className="process-item">
                    <span className="process-num">02</span>
                    <div>
                      <strong>Signal inspection</strong>
                      <small>Known warning patterns and structural clues are checked.</small>
                    </div>
                  </div>
                  <div className="process-item">
                    <span className="process-num">03</span>
                    <div>
                      <strong>Risk scoring</strong>
                      <small>Signals are weighted into a transparent score out of 100.</small>
                    </div>
                  </div>
                  <div className="process-item">
                    <span className="process-num">04</span>
                    <div>
                      <strong>Actionable report</strong>
                      <small>Review highlighted findings and safer next steps.</small>
                    </div>
                  </div>
                </div>
              </div>

              <div className="aside-callout">
                Always verify unexpected urgent requests through an independent, trusted channel.
              </div>
            </aside>
          </div>
        </div>
      </main>

      <Report report={report} />

      <footer className="site-footer">
        <div className="container footer-inner">
          <span className="footer-brand">VERILENS</span>
          <span>Digital trust inspection &amp; risk analysis.</span>
          <span>© 2026 VERILENS</span>
        </div>
      </footer>
    </div>
  )
}