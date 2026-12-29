
import { useState } from 'react'

const API = import.meta.env.VITE_API_URL || 'http://localhost:8000'

// --------------------------------------------------
// REUSABLE REPORT COMPONENT
// --------------------------------------------------

function Report({ report }) {
  if (!report) return null

  const color =
    report.risk_level === 'High'
      ? 'high'
      : report.risk_level === 'Medium'
      ? 'medium'
      : 'low'

  const classification = report.classification || 'inconclusive'

  const classificationLabels = {
    phishing: 'Potential Phishing',
    scam: 'Potential Scam',
    suspicious_claim: 'Suspicious Claim',
    legitimate: 'No Significant Warning Detected',
    inconclusive: 'Inconclusive'
  }

  const classificationColor = {
    phishing: 'high',
    scam: 'high',
    suspicious_claim: 'medium',
    legitimate: 'low',
    inconclusive: 'medium'
  }

  return (
    <section className="report">

      {/* REPORT HEADER */}

      <div className="report-head">
        <div>
          <span className="eyebrow">VERILENS TRUST REPORT</span>
          <h2>Analysis complete</h2>
        </div>

        <span className={`risk ${color}`}>
          {report.risk_level} risk
        </span>
      </div>

      {/* CLASSIFICATION */}

      <div className="classification-panel">
        <span className="eyebrow">CONTENT CLASSIFICATION</span>

        <h3>
          {classificationLabels[classification] ||
            classification.replaceAll('_', ' ')}
        </h3>

        <span className={`risk ${classificationColor[classification] || 'medium'}`}>
          {classification.replaceAll('_', ' ')}
        </span>

        <p>
          {report.ai_enabled
            ? 'AI-assisted contextual assessment'
            : 'Rule-based assessment only'}
        </p>
      </div>

      {/* SCORES */}

      <div className="scores">

        <div>
          <small>Risk score</small>
          <strong>{report.risk_score ?? 'N/A'}/100</strong>
        </div>

        <div>
          <small>Assessment confidence</small>
          <strong>{report.confidence ?? 'N/A'}%</strong>
        </div>

      </div>

      <p className="score-note">
        Risk score indicates detected warning signals. Confidence
        describes the reliability of the assessment, not the
        probability that the content is fraudulent.
      </p>

      {/* DETECTED SIGNALS */}

      <h3>What we noticed</h3>

      {report.signals?.length > 0 ? (
        <ul className="signal-list">
          {report.signals.map((signal, index) => (
            <li key={index}>
              <b>{signal.name}</b>

              <span>{signal.detail}</span>

              {signal.severity && (
                <small>
                  Severity: {signal.severity}
                </small>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p>No configured warning patterns were detected.</p>
      )}

      {/* EVIDENCE */}

      <h3>Evidence</h3>

      {report.evidence?.length > 0 ? (
        <ul>
          {report.evidence.map((item, index) => (
            <li key={index}>
              {typeof item === 'string'
                ? item
                : (
                  <>
                    <b>{item.indicator || item.type}</b>
                    <span>{item.description}</span>
                  </>
                )}
            </li>
          ))}
        </ul>
      ) : (
        <p>No additional evidence was available.</p>
      )}

      {/* EXPLAINABLE SCORING */}

      <h3>Risk score breakdown</h3>

      {report.score_breakdown?.length > 0 ? (
        <>
          <ul className="score-breakdown">
            {report.score_breakdown.map((item, index) => (
              <li key={index}>
                <b>{item.indicator}</b>

                <span>
                  +{item.points} points
                </span>

                <small>{item.reason}</small>
              </li>
            ))}
          </ul>

          <p className="score-note">
            Contributions are additive and the final score is capped
            at 100. They are indicators, not independently verified
            probabilities.
          </p>
        </>
      ) : (
        <p>No individual score contributions were recorded.</p>
      )}

      {/* EXPLANATION */}

      <h3>AI Explanation</h3>

      <p>{report.explanation}</p>

      {/* UNCERTAINTY */}

      <h3>Uncertainty & Limitations</h3>

      <ul>
        {report.uncertainty?.map((item, index) => (
          <li key={index}>{item}</li>
        ))}
      </ul>

      {/* NEXT STEPS */}

      <h3>Safer next steps</h3>

      <ol>
        {report.next_steps?.map((item, index) => (
          <li key={index}>{item}</li>
        ))}
      </ol>

      {/* LIMITATIONS */}

      <div className="disclaimer">
        {report.limitations?.map((item, index) => (
          <p key={index}>{item}</p>
        ))}
      </div>

    </section>
  )
}


// --------------------------------------------------
// MAIN APPLICATION
// --------------------------------------------------

export default function App() {

  const [mode, setMode] = useState('text')

  const [text, setText] = useState('')
  const [url, setUrl] = useState('')
  const [file, setFile] = useState(null)

  const [report, setReport] = useState(null)

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')


  // ------------------------------------------------
  // ANALYSIS REQUEST
  // ------------------------------------------------

  async function analyze(e) {
    e.preventDefault()

    setBusy(true)
    setError('')
    setReport(null)

    try {
      let response

      if (mode === 'text') {

        response = await fetch(`${API}/api/analyze/text`, {
          method: 'POST',

          headers: {
            'Content-Type': 'application/json'
          },

          body: JSON.stringify({ text })
        })

      } else if (mode === 'url') {

        response = await fetch(`${API}/api/analyze/url`, {
          method: 'POST',

          headers: {
            'Content-Type': 'application/json'
          },

          body: JSON.stringify({ url })
        })

      } else {

        if (!file) {
          throw new Error('Please select a screenshot first.')
        }

        const body = new FormData()

        body.append('file', file)

        response = await fetch(`${API}/api/analyze/image`, {
          method: 'POST',
          body
        })
      }

      // Handle API response safely

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          data.detail || 'Analysis failed. Please try again.'
        )
      }

      setReport(data)

    } catch (err) {

      setError(
        err.message || 'Could not connect to the VeriLens API.'
      )

    } finally {

      setBusy(false)

    }
  }


  // ------------------------------------------------
  // INPUT MODE SWITCHING
  // ------------------------------------------------

  function changeMode(newMode) {
    setMode(newMode)
    setError('')
    setReport(null)
  }


  // ------------------------------------------------
  // APPLICATION UI
  // ------------------------------------------------

  return (

    <main className="page">

      {/* NAVIGATION */}

      <nav>

        <div className="brand">
          <span className="brand-mark">V</span>
          VERILENS
        </div>

        <span className="nav-note">
          ANALYSE · VERIFY · EXPLAIN · ACT
        </span>

      </nav>


      {/* HERO SECTION */}

      <section className="hero">

        <div className="hero-copy">

          <span className="eyebrow">
            YOUR DIGITAL TRUST ASSISTANT
          </span>

          <h1>
            See beyond the screen.
            <br />
            <em>Trust what you verify.</em>
          </h1>

          <p>
            Review suspicious messages, links and screenshots.
            Understand the signals, available evidence, and what
            remains uncertain before you act.
          </p>

        </div>

        <div className="hero-symbol">◈</div>

      </section>


      {/* ANALYSIS WORKSPACE */}

      <section className="workspace">

        <div className="section-top">

          <div>
            <span className="eyebrow">
              START A REVIEW
            </span>

            <h2>What would you like to check?</h2>
          </div>

          <span className="step">
            01 / INPUT
          </span>

        </div>


        {/* INPUT TABS */}

        <div className="tabs">

          <button
            type="button"
            className={mode === 'text' ? 'active' : ''}
            onClick={() => changeMode('text')}
          >
            Message or claim
          </button>

          <button
            type="button"
            className={mode === 'url' ? 'active' : ''}
            onClick={() => changeMode('url')}
          >
            Website URL
          </button>

          <button
            type="button"
            className={mode === 'image' ? 'active' : ''}
            onClick={() => changeMode('image')}
          >
            Screenshot
          </button>

        </div>


        {/* INPUT FORM */}

        <form onSubmit={analyze}>

          {mode === 'text' && (

            <textarea
              required
              minLength="8"
              value={text}
              onChange={e => setText(e.target.value)}
              placeholder="Paste a suspicious message, online claim, job offer or forwarded text here..."
            />

          )}


          {mode === 'url' && (

            <input
              required
              type="url"
              value={url}
              onChange={e => setUrl(e.target.value)}
              placeholder="https://example.com"
            />

          )}


          {mode === 'image' && (

            <label className="upload">

              <input
                required
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={e => {
                  setFile(e.target.files?.[0] || null)
                  setReport(null)
                  setError('')
                }}
              />

              <span className="upload-icon">↥</span>

              <b>
                {file
                  ? file.name
                  : 'Choose a screenshot to review'}
              </b>

              <small>
                PNG, JPG or WEBP · Maximum 5 MB · OCR extracts text only
              </small>

            </label>

          )}


          {/* SUBMIT */}

          <div className="form-foot">

            <span>
              Do not submit passwords, OTPs or private financial information.
            </span>

            <button
              type="submit"
              className="primary"
              disabled={busy || (mode === 'image' && !file)}
            >

              {busy
                ? 'Analysing content...'
                : 'Analyse content →'}

            </button>

          </div>

        </form>


        {/* ERROR MESSAGE */}

        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

      </section>


      {/* INTELLIGENCE REPORT */}

      <Report report={report} />


      {/* FOOTER */}

      <footer>

        <b>VERILENS</b>

        <span>
          Evidence-aware digital trust · A result is guidance, not a guarantee.
        </span>

      </footer>

    </main>

  )
}
