import React, { useEffect, lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation, useParams } from 'react-router-dom';
import { AnimatePresence } from 'framer-motion';
import { HelmetProvider } from 'react-helmet-async';
import { Navbar } from './components/Navbar';
import { Footer } from './components/Footer';
import { ScrollToTopButton } from './components/ScrollToTop';
import { ParticleField } from './components/ParticleField';
import { MountainLoader } from './components/MountainLoader';
import { Home } from './pages/Home';
import { ErrorBoundary } from './components/ErrorBoundary';

// Lazy-loaded pages & widgets for optimal initial bundle / Core Web Vitals
const AiChatbot    = lazy(() => import('./components/AiChatbot').then(m => ({ default: m.AiChatbot })));
const FileScan     = lazy(() => import('./pages/FileScan').then(m => ({ default: m.FileScan })));
const UrlScanPage  = lazy(() => import('./pages/UrlScanPage').then(m => ({ default: m.UrlScanPage })));
const SearchPage   = lazy(() => import('./pages/SearchPage').then(m => ({ default: m.SearchPage })));
const Results      = lazy(() => import('./pages/Results').then(m => ({ default: m.Results })));
const IpLookup     = lazy(() => import('./pages/IpLookup').then(m => ({ default: m.IpLookup })));
const ThreatGraph  = lazy(() => import('./pages/ThreatGraph').then(m => ({ default: m.ThreatGraph })));
const IocHunter    = lazy(() => import('./pages/IocHunter').then(m => ({ default: m.IocHunter })));
const YaraScanner  = lazy(() => import('./pages/YaraScanner').then(m => ({ default: m.YaraScanner })));
const WebScan      = lazy(() => import('./pages/WebScan').then(m => ({ default: m.WebScan })));
const About        = lazy(() => import('./pages/About').then(m => ({ default: m.About })));
const Privacy      = lazy(() => import('./pages/Privacy').then(m => ({ default: m.Privacy })));
const Terms        = lazy(() => import('./pages/Terms').then(m => ({ default: m.Terms })));
const Rules        = lazy(() => import('./pages/Rules').then(m => ({ default: m.Rules })));
const Contact      = lazy(() => import('./pages/Contact').then(m => ({ default: m.Contact })));
const NotFound     = lazy(() => import('./pages/NotFound').then(m => ({ default: m.NotFound })));

const PageLoader: React.FC = () => (
  <div style={{ minHeight: '70vh', display: 'flex', alignItems: 'center', justifyContent: 'center', paddingTop: '80px' }}>
    <MountainLoader label="Loading module..." />
  </div>
);

// IP redirect: /ip/:query → /ip-address/:query
const IpRedirect: React.FC = () => {
  const { query, tab } = useParams<{ query: string; tab?: string }>();
  return <Navigate to={tab ? `/ip-address/${query}/${tab}` : `/ip-address/${query}`} replace />;
};

const ScrollToTop = () => {
  const { pathname } = useLocation();
  React.useEffect(() => { window.scrollTo(0, 0); }, [pathname]);
  return null;
};

const AnimatedRoutes = () => {
  const location = useLocation();
  return (
    <AnimatePresence mode="wait">
      <Suspense fallback={<PageLoader />}>
        <Routes location={location} key={location.pathname}>
          {/* ── Primary Scanner Pages ── */}
          <Route path="/"          element={<Home />} />
          <Route path="/file"      element={<FileScan />} />
          <Route path="/url"       element={<UrlScanPage />} />
          <Route path="/search"    element={<SearchPage />} />
          <Route path="/lookup"    element={<Navigate to="/search" replace />} />

          {/* ── Legacy redirects ── */}
          <Route path="/gui/home/upload" element={<Navigate to="/file" replace />} />
          <Route path="/gui/home/url"    element={<Navigate to="/url" replace />} />
          <Route path="/gui/home/search" element={<Navigate to="/search" replace />} />
          <Route path="/url-scan"        element={<Navigate to="/url" replace />} />

          {/* ── Dedicated Tool Pages ── */}
          <Route path="/webscan"       element={<WebScan />} />
          <Route path="/threat-graph"  element={<ThreatGraph />} />
          <Route path="/ioc-hunter"    element={<IocHunter />} />
          <Route path="/hunter"        element={<Navigate to="/ioc-hunter" replace />} />
          <Route path="/yara"          element={<YaraScanner />} />
          <Route path="/yara-scanner"  element={<Navigate to="/yara" replace />} />

          {/* ── IP Intelligence ── */}
          <Route path="/ip-intelligence" element={<IpLookup />} />
          <Route path="/ip-lookup"       element={<Navigate to="/ip-intelligence" replace />} />

          {/* ── Analysis Results ── */}
          <Route path="/file/:hash/:tab?"        element={<Results />} />
          <Route path="/file/*"                  element={<Results />} />
          <Route path="/url/:id/:tab?"           element={<Results />} />
          <Route path="/domain/:query/:tab?"     element={<Results />} />
          <Route path="/ip-address/:query/:tab?" element={<Results />} />
          <Route path="/ip/:query/:tab?"         element={<IpRedirect />} />

          {/* ── Legal / Info ── */}
          <Route path="/about"   element={<About />} />
          <Route path="/privacy" element={<Privacy />} />
          <Route path="/terms"   element={<Terms />} />
          <Route path="/rules"   element={<Rules />} />
          <Route path="/contact" element={<Contact />} />

          {/* ── 404 ── */}
          <Route path="*" element={<NotFound />} />
        </Routes>
      </Suspense>
    </AnimatePresence>
  );
};

export const App: React.FC = () => {
  useEffect(() => {
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;

    let rafId = 0;
    let lastX = 0.5;
    let lastY = 0.5;

    const handleMouseMove = (e: MouseEvent) => {
      lastX = e.clientX / (window.innerWidth || 1);
      lastY = e.clientY / (window.innerHeight || 1);
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        const glow = document.getElementById('ambient-glow');
        if (glow) {
          glow.style.background = `radial-gradient(circle at ${lastX * 100}% ${lastY * 100}%, rgba(232, 25, 44, 0.15) 0%, rgba(232, 25, 44, 0.02) 40%, transparent 60%)`;
        }
      });
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, []);

  return (
    <HelmetProvider>
      <BrowserRouter>
        <ScrollToTop />

        {/* Global background layers */}
        <div className="mountain-bg" aria-hidden="true" />
        <div className="vignette-overlay" aria-hidden="true" />
        <div className="ambient-glow" aria-hidden="true" id="ambient-glow" />
        <div className="grain-overlay" aria-hidden="true" />

        {/* Ember watermark */}
        <div style={{ position: 'fixed', bottom: -140, left: '50%', transform: 'translateX(-50%) scale(2)', opacity: 0.04, zIndex: 0, pointerEvents: 'none' }} aria-hidden="true">
          <MountainLoader />
        </div>

        {/* Floating ember particles */}
        <ParticleField count={28} />

        <div style={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', position: 'relative', zIndex: 1 }}>
          <Navbar />
          <main style={{ flex: 1 }}>
            <ErrorBoundary>
              <AnimatedRoutes />
            </ErrorBoundary>
          </main>
          <Footer />
          <Suspense fallback={null}>
            <AiChatbot />
          </Suspense>
          <ScrollToTopButton />
        </div>
      </BrowserRouter>
    </HelmetProvider>
  );
};
