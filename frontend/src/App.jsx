import { useEffect, useState } from "react";
import "./App.css";
import LandingPage from "./LandingPage";

const API = "http://127.0.0.1:5000/api";

export default function App() {
  const [token, setToken] = useState(localStorage.getItem("aidci_token") || "");
  const [user, setUser] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem("aidci_user") || "null");
    } catch {
      return null;
    }
  });

  // Auth state
  const [authMode, setAuthMode] = useState("login");
  const [showAuth, setShowAuth] = useState(false);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authErr, setAuthErr] = useState("");

  // Workspace state
  const [cases, setCases] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [activeCase, setActiveCase] = useState(null);
  const [newTitle, setNewTitle] = useState("");
  const [newType, setNewType] = useState("UPI Fraud");
  const [uploading, setUploading] = useState(false);
  const [verifyMap, setVerifyMap] = useState({});
  const [msg, setMsg] = useState("");

  const authHeaders = () => ({ Authorization: `Bearer ${token}` });

  const loadCases = async () => {
    if (!token) return;
    const res = await fetch(`${API}/cases`, { headers: authHeaders() });
    if (res.status === 401) {
      logout();
      return;
    }
    const data = await res.json();
    setCases(data);
    if (data.length && !selectedId) setSelectedId(data[0].id);
  };

  const loadCaseDetail = async (id) => {
    if (!token || !id) return;
    const res = await fetch(`${API}/cases/${id}`, { headers: authHeaders() });
    if (res.ok) setActiveCase(await res.json());
  };

  useEffect(() => {
    loadCases();
  }, [token]);

  useEffect(() => {
    loadCaseDetail(selectedId);
  }, [selectedId]);

  const handleAuth = async (e) => {
    e.preventDefault();
    setAuthErr("");
    const endpoint = authMode === "login" ? "login" : "register";
    const payload =
      authMode === "login" ? { email, password } : { name, email, password };
    const res = await fetch(`${API}/auth/${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      setAuthErr(data.error || "Authentication failed");
      return;
    }
    localStorage.setItem("aidci_token", data.token);
    localStorage.setItem("aidci_user", JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
  };

  const logout = () => {
    localStorage.removeItem("aidci_token");
    localStorage.removeItem("aidci_user");
    setToken("");
    setUser(null);
    setCases([]);
    setSelectedId(null);
    setActiveCase(null);
  };

  const handleCreateCase = async (e) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const res = await fetch(`${API}/cases`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ title: newTitle, crime_type: newType }),
    });
    if (res.ok) {
      const created = await res.json();
      setNewTitle("");
      await loadCases();
      setSelectedId(created.id);
    }
  };

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !selectedId) return;
    setUploading(true);
    setMsg("Analyzing evidence...");
    const form = new FormData();
    form.append("file", file);
    const res = await fetch(`${API}/cases/${selectedId}/evidence`, {
      method: "POST",
      headers: authHeaders(),
      body: form,
    });
    setUploading(false);
    e.target.value = "";
    if (res.ok) {
      setMsg("Evidence hashed, logged, and analyzed.");
      await loadCaseDetail(selectedId);
      await loadCases();
    } else {
      const err = await res.json().catch(() => ({}));
      setMsg(err.error || "Upload failed.");
    }
  };

  const handleVerify = async (evId) => {
    const res = await fetch(`${API}/evidence/${evId}/verify`, {
      method: "POST",
      headers: authHeaders(),
    });
    if (res.ok) {
      const data = await res.json();
      setVerifyMap((prev) => ({ ...prev, [evId]: data.intact }));
      await loadCaseDetail(selectedId);
    }
  };

  const handleDownloadPdf = async () => {
    if (!activeCase) return;
    const res = await fetch(`${API}/cases/${activeCase.id}/report`, {
      headers: authHeaders(),
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeCase.case_number}_Dossier.pdf`;
    a.click();
    URL.revokeObjectURL(url);
    await loadCaseDetail(activeCase.id);
  };

  const riskBadge = (score = 0) => {
    if (score >= 70) return "badge badge-high";
    if (score >= 40) return "badge badge-warn";
    return "badge badge-ok";
  };

  if (!token && !showAuth) {
    return (
      <LandingPage
        onSignIn={() => { setAuthMode("login"); setShowAuth(true); }}
        onRegister={() => { setAuthMode("register"); setShowAuth(true); }}
      />
    );
  }

  if (!token) {
    return (
      <div className="auth-wrap">
        <div className="auth-card">
          <div className="brand" style={{cursor:"pointer"}} onClick={() => setShowAuth(false)}>AIDCI Case Desk</div>
          <div className="subtitle">
            Digital Crime Investigation &amp; Forensic Evidence Workspace
          </div>

          <form onSubmit={handleAuth}>
            {authMode === "register" && (
              <>
                <label className="field-label">Full Name</label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Investigator name"
                  required
                />
              </>
            )}
            <label className="field-label">Email Address</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@agency.local"
              required
            />
            <label className="field-label">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 6 characters"
              required
            />
            {authErr && <div className="error">{authErr}</div>}
            <button type="submit" className="btn-primary full">
              {authMode === "login" ? "Sign in" : "Create investigator account"}
            </button>
          </form>

          <div style={{ marginTop: 14, textAlign: "center" }}>
            <button
              className="btn-soft full"
              onClick={() => {
                setAuthErr("");
                setAuthMode(authMode === "login" ? "register" : "login");
              }}
            >
              {authMode === "login"
                ? "New investigator? Register"
                : "Already have an account? Sign in"}
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Aggregate extracted indicators
  const allPhones = new Set();
  const allUpis = new Set();
  const allUtrs = new Set();
  const allUrls = new Set();
  const allAmounts = new Set();
  const timeline = [];
  let peakRisk = 0;

  (activeCase?.evidence || []).forEach((ev) => {
    const a = ev.analysis || {};
    if (typeof a.risk_score === "number") peakRisk = Math.max(peakRisk, a.risk_score);
    const e = a.entities || {};
    (e.phones || []).forEach((v) => allPhones.add(v));
    (e.upi_ids || []).forEach((v) => allUpis.add(v));
    (e.utr_numbers || []).forEach((v) => allUtrs.add(v));
    (e.urls || []).forEach((v) => allUrls.add(v));
    (e.amounts || []).forEach((v) => allAmounts.add(v));
    (a.timeline_events || []).forEach((t) =>
      timeline.push({ ...t, source: ev.original_filename })
    );
  });

  const ChipGroup = ({ label, items }) => (
    <div style={{ marginBottom: 10 }}>
      <div className="muted" style={{ fontSize: 12, fontWeight: 600 }}>{label}</div>
      {items.length ? (
        <div className="chips">
          {items.map((v, i) => (
            <span className="chip" key={i}>{v}</span>
          ))}
        </div>
      ) : (
        <div className="muted" style={{ fontSize: 12 }}>None extracted</div>
      )}
    </div>
  );

  return (
    <div className="layout">
      <aside className="sidebar">
        <div>
          <div className="brand">AIDCI Case Desk</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
            {user?.name || "Investigator"} &middot; {user?.role || "investigator"}
          </div>
        </div>

        <form onSubmit={handleCreateCase}>
          <div className="sidebar-section">New Case</div>
          <input
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            placeholder="Case title (e.g. KYC UPI Fraud)"
          />
          <select value={newType} onChange={(e) => setNewType(e.target.value)}>
            <option>UPI Fraud</option>
            <option>Phishing</option>
            <option>Impersonation</option>
            <option>Job Scam</option>
            <option>Harassment</option>
            <option>Other</option>
          </select>
          <button type="submit" className="btn-primary full">
            Open case file
          </button>
        </form>

        <div style={{ flex: 1, overflowY: "auto" }}>
          <div className="sidebar-section">Cases ({cases.length})</div>
          {cases.map((c) => (
            <div
              key={c.id}
              className={`case-item ${c.id === selectedId ? "active" : ""}`}
              onClick={() => {
                setSelectedId(c.id);
                setMsg("");
              }}
            >
              <div className="case-num">{c.case_number}</div>
              <div className="case-title">{c.title}</div>
              <div className="case-meta">
                <span>{c.crime_type}</span>
                <span>{c.evidence_count} files</span>
              </div>
            </div>
          ))}
        </div>

        <button className="btn-danger full" onClick={logout}>
          Sign out
        </button>
      </aside>

      <main className="main">
        {!activeCase ? (
          <div className="card">
            <h3>No case selected</h3>
            <p className="muted">
              Create a new case from the left panel to begin uploading and verifying evidence.
            </p>
          </div>
        ) : (
          <>
            <div className="topbar">
              <div>
                <div className="case-num">{activeCase.case_number}</div>
                <h2>{activeCase.title}</h2>
                <div className="row" style={{ marginTop: 6 }}>
                  <span className="badge badge-warn">{activeCase.crime_type}</span>
                  <span className={riskBadge(peakRisk)}>Peak Risk: {peakRisk}/100</span>
                  <span
                    className={`badge ${
                      activeCase.audit_chain?.chain_valid ? "badge-ok" : "badge-high"
                    }`}
                  >
                    {activeCase.audit_chain?.chain_valid
                      ? "Audit Chain Intact"
                      : "Tamper Alert"}
                  </span>
                </div>
              </div>
              <button className="btn-primary" onClick={handleDownloadPdf}>
                Export PDF Dossier
              </button>
            </div>

            <div className="card">
              <h3>Evidence Intake</h3>
              <div className="row">
                <label className="btn-soft" style={{ display: "inline-block" }}>
                  {uploading ? "Processing..." : "Upload evidence file"}
                  <input
                    type="file"
                    accept=".png,.jpg,.jpeg,.webp,.pdf,.txt,.eml,.mp3,.wav,.m4a"
                    style={{ display: "none" }}
                    onChange={handleUpload}
                    disabled={uploading}
                  />
                </label>
                <span className="muted">
                  Supports PNG, JPG, PDF, TXT, EML, MP3, WAV, M4A (max 25 MB)
                </span>
              </div>
              {msg && <div className="muted" style={{ marginTop: 8 }}>{msg}</div>}
            </div>

            <div className="grid-2">
              <div className="card">
                <h3>Extracted Indicators</h3>
                <ChipGroup label="Phone Numbers" items={[...allPhones]} />
                <ChipGroup label="UPI IDs" items={[...allUpis]} />
                <ChipGroup label="UTR / Reference IDs" items={[...allUtrs]} />
                <ChipGroup label="Amounts" items={[...allAmounts]} />
                <ChipGroup label="Suspicious URLs" items={[...allUrls]} />
              </div>

              <div className="card">
                <h3>Incident Timeline</h3>
                {timeline.length ? (
                  timeline
                    .sort((a, b) => (a.timestamp || "").localeCompare(b.timestamp || ""))
                    .map((t, i) => (
                      <div className="tl-item" key={i}>
                        <div style={{ fontSize: 11, color: "var(--accent)", fontWeight: 700 }}>
                          {t.timestamp || "Unknown"} &middot; {t.actor || "Unknown"}
                        </div>
                        <div style={{ fontSize: 13 }}>{t.event}</div>
                        <div className="muted" style={{ fontSize: 11 }}>Source: {t.source}</div>
                      </div>
                    ))
                ) : (
                  <div className="muted">Upload evidence to extract timeline events.</div>
                )}
              </div>
            </div>

            <div className="card">
              <h3>Evidence Vault ({activeCase.evidence?.length || 0})</h3>
              {activeCase.evidence?.length ? (
                activeCase.evidence.map((ev) => (
                  <div
                    key={ev.id}
                    style={{
                      borderTop: "1px solid var(--surface-alt)",
                      padding: "12px 0",
                    }}
                  >
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <div>
                        <strong style={{ fontSize: 13.5 }}>{ev.original_filename}</strong>{" "}
                        <span className={riskBadge(ev.analysis?.risk_score || 0)}>
                          {ev.analysis?.risk_score ?? 0}/100 &middot; {ev.analysis?.risk_level || "N/A"}
                        </span>
                      </div>
                      <button className="btn-soft" onClick={() => handleVerify(ev.id)}>
                        Verify SHA-256
                      </button>
                    </div>
                    <div className="mono" style={{ marginTop: 4 }}>
                      SHA-256: {ev.sha256_hash}
                    </div>
                    {verifyMap[ev.id] !== undefined && (
                      <div style={{ marginTop: 4 }}>
                        <span className={`badge ${verifyMap[ev.id] ? "badge-ok" : "badge-high"}`}>
                          {verifyMap[ev.id] ? "Integrity Verified (Intact)" : "Hash Mismatch Detected"}
                        </span>
                      </div>
                    )}
                    {ev.analysis?.summary && (
                      <div style={{ fontSize: 13, marginTop: 6, color: "var(--ink-2)" }}>
                        {ev.analysis.summary}
                      </div>
                    )}
                  </div>
                ))
              ) : (
                <div className="muted">No files uploaded yet.</div>
              )}
            </div>

            <div className="card">
              <h3>Chain-of-Custody Audit Log</h3>
              {activeCase.audit_logs?.map((a) => (
                <div className="audit-row" key={a.id}>
                  <div>
                    <strong>{a.action}</strong> &mdash;{" "}
                    <span className="muted">{a.details}</span>
                  </div>
                  <div className="mono">{a.entry_hash.slice(0, 12)}...</div>
                </div>
              ))}
            </div>
          </>
        )}
      </main>
    </div>
  );
}