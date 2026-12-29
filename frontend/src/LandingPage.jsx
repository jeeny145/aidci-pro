import "./App.css";

export default function LandingPage({ onSignIn, onRegister }) {
  return (
    <div className="lp">
      <header className="lp-nav">
        <div className="brand">AIDCI Case Desk</div>
        <div className="row">
          <button className="btn-soft" onClick={onSignIn}>Sign in</button>
          <button className="btn-primary" onClick={onRegister}>Get started</button>
        </div>
      </header>

      <section className="lp-hero">
        <div className="lp-tag">Digital Forensics &amp; Cybercrime Casework</div>
        <h1>Organize scattered digital evidence into verified, court-ready dossiers.</h1>
        <p>
          Upload chat exports, payment screenshots, phishing emails, PDFs, and call
          recordings. AIDCI extracts key fraud indicators, preserves cryptographic
          SHA-256 chain of custody, and generates structured PDF reports aligned with
          Indian cybercrime investigation workflows.
        </p>
        <div className="row">
          <button className="btn-primary" onClick={onRegister}>Open Case Desk</button>
          <button className="btn-soft" onClick={onSignIn}>Investigator Sign in</button>
        </div>
      </section>

      <section className="lp-section">
        <div className="lp-grid">
          <div className="lp-card">
            <div className="lp-num">01 / INTAKE</div>
            <h4>Multimodal Evidence Parsing</h4>
            <p>
              Automatically extracts phone numbers, UPI IDs, UTR transaction references,
              amounts, suspicious URLs, and chronological timelines across file formats.
            </p>
          </div>
          <div className="lp-card">
            <div className="lp-num">02 / INTEGRITY</div>
            <h4>Tamper-Evident Custody</h4>
            <p>
              Every upload is sealed with 64 KB chunked SHA-256 hashing and recorded in a
              hash-chained audit log so any unauthorized edit triggers an alert.
            </p>
          </div>
          <div className="lp-card">
            <div className="lp-num">03 / REPORTING</div>
            <h4>Police-Ready PDF Dossiers</h4>
            <p>
              Export a clean case brief complete with entity tables, integrity digests,
              audit trail, and a draft Section 63 BSA, 2023 certificate annexure.
            </p>
          </div>
        </div>
      </section>

      <section className="lp-section">
        <div className="card">
          <h3>Privacy &amp; Workflow</h3>
          <div className="lp-grid">
            <div>
              <strong>PII Redaction Layer</strong>
              <div className="muted" style={{ marginTop: 4 }}>
                Masks Aadhaar, PAN, and long account numbers before analysis while keeping
                payment UTR references intact.
              </div>
            </div>
            <div>
              <strong>Role-Based Access</strong>
              <div className="muted" style={{ marginTop: 4 }}>
                Protected with JWT authentication and scrypt password hashing for
                investigator accounts.
              </div>
            </div>
            <div>
              <strong>One-Click Verification</strong>
              <div className="muted" style={{ marginTop: 4 }}>
                Recompute SHA-256 digests directly from the evidence vault to confirm files
                remain untouched.
              </div>
            </div>
          </div>
        </div>
      </section>

      <footer className="lp-foot">
        <span>AIDCI &mdash; AI Digital Crime Investigator</span>
        <span>Built for structured cybercrime investigation &amp; forensic integrity</span>
      </footer>
    </div>
  );
}
