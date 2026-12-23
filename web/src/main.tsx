import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";
import { Account, Activity, People } from "./access";
import { atLeast, queryClient } from "./api";
import { Hostnames, Platforms, Scanned } from "./locations";
import { CaReports, Findings, Insights } from "./insights";
import { Domains, Integrations, Zones } from "./integrations";
import { CertificatePage, Inventory } from "./inventory";
import { ReplacementPage } from "./replacements";
import { Scanners } from "./scanners";
import { SignIn, signOut, useMeta, useSession } from "./session";
import "./style.css";
import { ErrorNote } from "./ui";
import { Workflows } from "./workflows";

function App() {
  const session = useSession();
  const meta = useMeta();
  if (session.isPending) return null;
  if (session.error) {
    return (
      <main>
        <ErrorNote error={session.error} />
      </main>
    );
  }
  const me = session.data;
  if (!me) return <SignIn />;
  return (
    <>
      <header className="top">
        <NavLink to="/" className="brand" aria-label="ClusterFuck CLM home">
          <img src="/icon.svg" alt="" width="26" height="26" />
          <span>ClusterFuck CLM</span>
        </NavLink>
        <nav>
          <NavLink to="/" end>
            Certificates
          </NavLink>
          <NavLink to="/insights">Insights</NavLink>
          <NavLink to="/locations">Locations</NavLink>
          <NavLink to="/domains">Domains</NavLink>
          <NavLink to="/workflows">Workflows</NavLink>
          <NavLink to="/integrations">Integrations</NavLink>
          <NavLink to="/scanners">Scanners</NavLink>
          <NavLink to="/teams">Teams</NavLink>
          {atLeast(me.role, "operator") && <NavLink to="/activity">Activity</NavLink>}
        </nav>
        <div className="who">
          <NavLink to="/account">{me.displayName}</NavLink>
          <button type="button" className="plain" onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>
      <Routes>
        <Route path="/" element={<Inventory />} />
        <Route path="/certificates/:id" element={<CertificatePage />} />
        <Route path="/replacements/:id" element={<ReplacementPage />} />
        <Route path="/insights" element={<Insights />} />
        <Route path="/insights/findings" element={<Findings />} />
        <Route path="/insights/cas" element={<CaReports />} />
        <Route path="/locations" element={<Hostnames />} />
        <Route path="/locations/platforms" element={<Platforms />} />
        <Route path="/locations/scanned" element={<Scanned />} />
        <Route path="/domains" element={<Domains />} />
        <Route path="/domains/zones" element={<Zones />} />
        <Route path="/workflows" element={<Workflows />} />
        <Route path="/integrations" element={<Integrations />} />
        <Route path="/scanners" element={<Scanners />} />
        <Route path="/teams" element={<People />} />
        {atLeast(me.role, "operator") && <Route path="/activity" element={<Activity />} />}
        <Route path="/account" element={<Account />} />
        <Route path="*" element={<main><p className="empty">There is nothing at this address.</p></main>} />
      </Routes>
      {meta.data && <footer className="version">Version {meta.data.version}</footer>}
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
