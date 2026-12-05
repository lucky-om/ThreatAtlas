import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { MagneticButton } from '../components/MagneticButton';
import { PageReveal } from '../components/PageReveal';
import { TiltWrapper } from '../components/TiltWrapper';
import { SEO } from '../components/SEO';

const FEATURES = [
  {
    icon: 'search_check',
    title: 'Multi-AV File Scanning',
    desc: 'Analyze files up to 100 MB via local SHA-256 hashing and deep forensics, with VirusTotal cloud scans up to 32 MB across 70+ AV engines.',
    path: '/file',
    color: 'var(--brand)',
    bg: 'var(--brand-dim)'
  },
  {
    icon: 'language',
    title: 'Web & URL Intelligence',
    desc: 'Analyze domains and URLs. Powered by PhishGuard, URLhaus, and our proprietary WebFox engine for deep DNS & TLS recon.',
    path: '/url',
    color: 'var(--module-webscan)',
    bg: 'var(--module-webscan-dim)'
  },
  {
    icon: 'radar',
    title: 'IP & Infrastructure',
    desc: 'Lookup IPv4/IPv6 addresses to identify malicious nodes, telecom carriers, and associated malware campaigns.',
    path: '/search',
    color: 'var(--module-ioc)',
    bg: 'var(--module-ioc-dim)'
  },
  {
    icon: 'search_insights',
    title: 'YARA Pattern Engine',
    desc: 'Test custom YARA signatures directly in your browser against live text or real threat telemetry attributes.',
    path: '/yara',
    color: 'var(--module-yara)',
    bg: 'var(--module-yara-dim)'
  },
  {
    icon: 'hub',
    title: 'Threat Graph',
    desc: 'Visualize complex relationships between IPs, domains, and files. Uncover complete adversarial infrastructure visually.',
    path: '/threat-graph',
    color: 'var(--status-malicious)',
    bg: 'var(--status-mal-dim)'
  },
  {
    icon: 'smart_toy',
    title: 'Atlas AI',
    desc: 'Chat with our advanced threat analyst AI. It summarizes findings, reverse-engineers scripts, and creates YARA rules on the fly.',
    path: '#',
    color: 'var(--brand-ember)',
    bg: 'var(--amber-dim)'
  }
];

const HOME_FAQS = [
  {
    question: 'What is ThreatAtlas?',
    answer: 'ThreatAtlas is a free, open-source cyber threat intelligence platform that correlates 70+ antivirus engines, PhishGuard phishing analysis, WebFox web reconnaissance, client-side YARA scanning, digital forensics, and Atlas AI across files, URLs, domains, hashes, and IPs.'
  },
  {
    question: 'What files, hashes, and targets can ThreatAtlas scan?',
    answer: 'You can inspect executable and document files up to 100 MB (hash-first with up to 32 MB multi-engine cloud upload), MD5/SHA-1/SHA-256 hashes, URLs, domains, IPv4/IPv6 addresses, websites, and batch IOC lists.'
  },
  {
    question: 'Is ThreatAtlas free and open source?',
    answer: 'Yes. ThreatAtlas is released under the MIT license and free to use online with no registration required for web lookups, local forensics, PhishGuard, WebFox, and in-browser YARA scanning.'
  },
  {
    question: 'How does ThreatAtlas protect privacy during scans?',
    answer: 'SHA-256 hashes, image steganography checks, and YARA rules run directly in your browser. Files sent to backend forensics endpoints are deleted immediately after processing, and scan history remains strictly in local browser storage.'
  }
];

const HOW_IT_WORKS_STEPS = [
  {
    step: '01',
    name: 'Submit Indicator or Artifact',
    text: 'Drop a file up to 100 MB, enter an MD5/SHA-1/SHA-256 hash, or paste any URL, domain, or IP address.'
  },
  {
    step: '02',
    name: 'Correlate 70+ Engines & Forensics',
    text: 'ThreatAtlas runs hash-first VirusTotal correlation alongside WebFox DNS/TLS recon, PhishGuard scoring, YARA rules, and format forensics.'
  },
  {
    step: '03',
    name: 'Review AI Triage & Export Report',
    text: 'Inspect vendor verdicts, MITRE ATT&CK infrastructure links in Threat Graph, Atlas AI guidance, and download a one-click PDF threat report.'
  }
];

export const Home: React.FC = () => {
  return (
    <>
      <SEO
        title="ThreatAtlas — Threat Intelligence & Malware Analysis"
        description="Free open-source cybersecurity threat intelligence platform. Analyze files, URLs, domains, hashes, and IPs across 70+ antivirus engines, YARA rules, PhishGuard, WebFox, and Atlas AI."
        keywords="threat intelligence platform, malware scanner, file hash checker, url phishing scanner, ip threat lookup, webfox recon, yara scanner online, threat graph, ThreatAtlas"
        path="/"
        faq={HOME_FAQS}
        howTo={{
          name: 'How to Analyze Malware, URLs, Domains, and IPs with ThreatAtlas',
          description: 'Three-step multi-engine threat intelligence and forensics workflow using ThreatAtlas.',
          steps: HOW_IT_WORKS_STEPS.map(s => ({ name: s.name, text: s.text }))
        }}
      />
      <div className="module-page" style={{ paddingTop: '80px', paddingBottom: '80px' }}>
        <div className="container" style={{ position: 'relative', zIndex: 10, maxWidth: '1200px', width: '100%' }}>
          <PageReveal>

            {/* Hero Section */}
            <div style={{ textAlign: 'center', marginBottom: '80px', marginTop: '40px' }}>
              <motion.div
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.5, ease: "easeOut" }}
                style={{
                  display: 'inline-flex', alignItems: 'center', gap: '8px',
                  padding: '6px 16px', marginBottom: '24px',
                  background: 'var(--brand-dim)', border: '1px solid var(--border)',
                  borderRadius: '999px',
                }}
              >
                <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--brand)' }}>bolt</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', fontWeight: 700, color: 'var(--brand)', letterSpacing: '0.14em' }}>
                  THREATATLAS ENGINE V2.0
                </span>
              </motion.div>

              <h1 style={{
                fontFamily: "'Space Grotesk', sans-serif",
                fontSize: 'clamp(32px, 5vw, 64px)',
                fontWeight: 800,
                lineHeight: 1.05,
                letterSpacing: '-0.03em',
                color: 'var(--on-surface)',
                marginBottom: '16px',
              }}>
                <span style={{ color: 'var(--brand)' }}>Threat</span> Intelligence & <span style={{ color: 'var(--brand)' }}>Malware</span> Analysis
              </h1>

              <p style={{
                fontFamily: 'var(--font-sans)',
                fontSize: '18px',
                color: 'var(--on-surface-2)',
                maxWidth: '700px',
                margin: '0 auto',
                lineHeight: 1.6,
                marginBottom: '40px'
              }}>
                ThreatAtlas is an advanced security intelligence platform. We combine 70+ AV engines, YARA rules, and deep forensic metadata extraction to help SOC analysts and researchers dissect malware, network infrastructure, and evasive payloads faster.
              </p>

              <div style={{ display: 'flex', gap: '16px', justifyContent: 'center', flexWrap: 'wrap' }}>
                <Link to="/file" style={{ textDecoration: 'none' }}>
                  <MagneticButton
                    magneticPull={0.2}
                    style={{
                      display: 'flex', alignItems: 'center', gap: '10px',
                      background: 'var(--brand)', color: '#fff',
                      border: 'none', borderRadius: '12px',
                      padding: '14px 28px',
                      fontFamily: 'var(--font-sans)', fontSize: '15px', fontWeight: 600,
                      cursor: 'pointer',
                      boxShadow: '0 0 20px var(--brand-glow)',
                    }}
                  >
                    <span className="material-symbols-outlined" style={{ fontSize: '18px' }}>rocket_launch</span>
                    START ANALYZING
                  </MagneticButton>
                </Link>
                <a href="#features" style={{ textDecoration: 'none' }}>
                  <MagneticButton
                    magneticPull={0.15}
                    style={{
                      display: 'flex', alignItems: 'center', gap: '10px',
                      background: 'var(--surface-2)', color: 'var(--on-surface)',
                      border: '1px solid var(--border-subtle)', borderRadius: '12px',
                      padding: '14px 28px',
                      fontFamily: 'var(--font-sans)', fontSize: '15px', fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    LEARN MORE
                  </MagneticButton>
                </a>
              </div>
            </div>

            {/* Features Bento Grid */}
            <motion.div
              initial="hidden"
              whileInView="visible"
              viewport={{ once: true, margin: "-100px" }}
              variants={{
                hidden: { opacity: 0 },
                visible: {
                  opacity: 1,
                  transition: { staggerChildren: 0.15 }
                }
              }}
              id="features"
              style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '24px' }}
            >
              {FEATURES.map((feature, i) => {
                const isAi = feature.title === 'Atlas AI';

                const cardContent = (
                  <div style={{ padding: '32px', height: '100%', display: 'flex', flexDirection: 'column' }}>
                    <div style={{
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      width: '48px', height: '48px', borderRadius: '12px',
                      background: feature.bg, color: feature.color,
                      marginBottom: '20px'
                    }}>
                      <span className="material-symbols-outlined" style={{ fontSize: '24px' }}>{feature.icon}</span>
                    </div>
                    <h3 style={{
                      fontFamily: 'var(--font-headline)', fontSize: '20px', fontWeight: 600,
                      color: 'var(--on-surface)', marginBottom: '12px', letterSpacing: '-0.01em'
                    }}>
                      {feature.title}
                    </h3>
                    <p style={{
                      fontFamily: 'var(--font-sans)', fontSize: '14px', color: 'var(--on-surface-3)',
                      lineHeight: 1.6, flex: 1
                    }}>
                      {feature.desc}
                    </p>

                    <div style={{ marginTop: 'auto', paddingTop: '24px' }}>
                      <motion.div
                        whileHover={{ x: 8 }}
                        transition={{ type: "spring", stiffness: 400, damping: 25 }}
                        style={{
                          display: 'inline-flex', alignItems: 'center', gap: '8px',
                          fontFamily: 'var(--font-mono)', fontSize: '12px', fontWeight: 600,
                          color: '#fff', background: feature.bg, padding: '8px 16px', borderRadius: '8px',
                          border: `1px solid ${feature.color}`
                        }}
                      >
                        LAUNCH MODULE
                        <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>arrow_forward</span>
                      </motion.div>
                    </div>
                  </div>
                );

                const Wrapper = ({ children }: { children: React.ReactNode }) => (
                  <TiltWrapper
                    maxRotation={3}
                    scaleOnHover={1.02}
                    className="feature-card"
                    style={{ height: '100%' }}
                  >
                    {children}
                  </TiltWrapper>
                );

                return (
                  <motion.div
                    key={i}
                    variants={{
                      hidden: { opacity: 0, y: 30, scale: 0.95 },
                      visible: { opacity: 1, y: 0, scale: 1, transition: { type: "spring", stiffness: 100, damping: 20 } }
                    }}
                    style={{ height: '100%' }}
                  >
                    {isAi ? (
                      <div onClick={() => window.dispatchEvent(new Event('open-ai-chat'))} style={{ cursor: 'pointer', height: '100%', display: 'block' }}>
                        <Wrapper>{cardContent}</Wrapper>
                      </div>
                    ) : (
                      <Link to={feature.path} style={{ textDecoration: 'none', display: 'block', height: '100%' }}>
                        <Wrapper>{cardContent}</Wrapper>
                      </Link>
                    )}
                  </motion.div>
                );
              })}
            </motion.div>

            {/* How ThreatAtlas Works (AEO HowTo Section) */}
            <section
              aria-labelledby="how-threatatlas-works"
              style={{ marginTop: '72px' }}
            >
              <div style={{ textAlign: 'center', marginBottom: '32px' }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', fontWeight: 700, color: 'var(--brand)', letterSpacing: '0.14em', textTransform: 'uppercase', marginBottom: '8px' }}>
                  INVESTIGATION WORKFLOW
                </div>
                <h2
                  id="how-threatatlas-works"
                  style={{ fontFamily: 'var(--font-headline)', fontSize: 'clamp(24px, 3vw, 34px)', fontWeight: 700, color: 'var(--on-surface)', margin: 0 }}
                >
                  How ThreatAtlas Works
                </h2>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '20px' }}>
                {HOW_IT_WORKS_STEPS.map((item) => (
                  <article
                    key={item.step}
                    className="glass-card"
                    style={{ padding: '24px 26px', borderTop: '2px solid var(--border-2)' }}
                  >
                    <div style={{ fontFamily: 'var(--font-mono)', fontSize: '12px', fontWeight: 800, color: 'var(--brand)', letterSpacing: '0.1em', marginBottom: '8px' }}>
                      STEP {item.step}
                    </div>
                    <h3 style={{ fontFamily: 'var(--font-headline)', fontSize: '18px', fontWeight: 600, color: 'var(--on-surface)', margin: '0 0 8px' }}>
                      {item.name}
                    </h3>
                    <p style={{ fontFamily: 'var(--font-sans)', fontSize: '14px', color: 'var(--on-surface-2)', lineHeight: 1.65, margin: 0 }}>
                      {item.text}
                    </p>
                  </article>
                ))}
              </div>
            </section>

            {/* Frequently Asked Questions (AEO & GEO Section) */}
            <section
              aria-labelledby="threatatlas-faq-heading"
              style={{ marginTop: '72px' }}
            >
              <div style={{ textAlign: 'center', marginBottom: '32px' }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', fontWeight: 700, color: 'var(--brand)', letterSpacing: '0.14em', textTransform: 'uppercase', marginBottom: '8px' }}>
                  ANSWERS & SPECIFICATIONS
                </div>
                <h2
                  id="threatatlas-faq-heading"
                  style={{ fontFamily: 'var(--font-headline)', fontSize: 'clamp(24px, 3vw, 34px)', fontWeight: 700, color: 'var(--on-surface)', margin: 0 }}
                >
                  Frequently Asked Questions
                </h2>
              </div>

              <div className="split-two-col">
                {HOME_FAQS.map((faq) => (
                  <article key={faq.question} className="glass-card" style={{ padding: '24px 26px' }}>
                    <h3 style={{ fontFamily: 'var(--font-headline)', fontSize: '17px', fontWeight: 600, color: 'var(--on-surface)', margin: '0 0 10px' }}>
                      {faq.question}
                    </h3>
                    <p style={{ fontFamily: 'var(--font-sans)', fontSize: '14px', color: 'var(--on-surface-2)', lineHeight: 1.68, margin: 0 }}>
                      {faq.answer}
                    </p>
                  </article>
                ))}
              </div>
            </section>

          </PageReveal>
        </div>
      </div>
    </>
  );
};
