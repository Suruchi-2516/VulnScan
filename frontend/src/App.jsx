import { AuthProvider, useAuth } from "./auth.jsx";
import { go, useRoute } from "./router.js";
import ScanPage from "./pages/ScanPage.jsx";
import ScanView from "./pages/ScanView.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import AuthPage from "./pages/AuthPage.jsx";
import HowPage from "./pages/HowPage.jsx";

function Header() {
  const { user, logout } = useAuth();
  return (
    <header className="site-header">
      <a className="brand" href="#/">VulnScan Lite</a>
      <nav aria-label="Main">
        <a href="#/how">How scoring works</a>
        {user ? (
          <>
            <a href="#/history">History</a>
            <button className="link" onClick={async () => { await logout(); go("/"); }}>Log out</button>
          </>
        ) : user === null ? (
          <a href="#/login">Log in</a>
        ) : null}
      </nav>
    </header>
  );
}

function Routes() {
  const { path, query } = useRoute();
  const scan = path.match(/^\/scan\/([A-Za-z0-9_-]{22})$/);
  if (scan) return <ScanView key={scan[1]} id={scan[1]} />;
  if (path === "/history") return <HistoryPage />;
  if (path === "/login") return <AuthPage mode="login" />;
  if (path === "/register") return <AuthPage mode="register" />;
  if (path === "/how") return <HowPage />;
  return <ScanPage initialUrl={query.get("url") || ""} />;
}

export default function App() {
  return (
    <AuthProvider>
      {/* The legal/safety message must be impossible to miss, on every page. */}
      <div className="notice" role="note">
        <strong>Only scan websites you own.</strong> This tool performs passive analysis only.
      </div>
      <Header />
      <main id="main">
        <Routes />
      </main>
      <footer className="site-footer">
        Teaching project. Scores reflect only the checks listed on the <a href="#/how">scoring page</a>.
      </footer>
    </AuthProvider>
  );
}
