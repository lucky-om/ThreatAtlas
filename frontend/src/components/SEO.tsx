import React from 'react';
import { Helmet } from 'react-helmet-async';

export interface BreadcrumbItem {
  name: string;
  path: string;
}

export interface FaqItem {
  question: string;
  answer: string;
}

export interface HowToSchema {
  name: string;
  description: string;
  steps: Array<{ name: string; text: string }>;
}

interface SEOProps {
  title?: string;
  description?: string;
  keywords?: string;
  type?: 'website' | 'article' | 'webapp';
  path?: string;
  image?: string;
  noIndex?: boolean;
  breadcrumbs?: BreadcrumbItem[];
  faq?: FaqItem[];
  howTo?: HowToSchema;
}

const SITE_DOMAIN = 'https://threatatlas.luckyverse.tech';
const DEFAULT_IMAGE = `${SITE_DOMAIN}/images/banner.png`;
const DEFAULT_KEYWORDS =
  'threat intelligence, malware analysis, file hash scanner, url scanner, ip lookup, web recon, yara rules, phishing detection, ioc hunter, cybersecurity, ThreatAtlas';

function normalizePath(rawPath: string): string {
  if (!rawPath || rawPath === '/') return '/';
  const cleaned = rawPath.split('?')[0].split('#')[0].replace(/\/+$/, '');
  return cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
}

export const SEO: React.FC<SEOProps> = ({
  title = 'ThreatAtlas',
  description = 'Free open-source cybersecurity threat intelligence platform. Analyze files, URLs, domains, hashes, and IPs across 70+ security engines with YARA, PhishGuard, WebFox, and Atlas AI.',
  keywords = DEFAULT_KEYWORDS,
  type = 'website',
  path = '/',
  image = DEFAULT_IMAGE,
  noIndex = false,
  breadcrumbs,
  faq,
  howTo,
}) => {
  const cleanPath = normalizePath(path);
  const canonicalUrl = cleanPath === '/' ? `${SITE_DOMAIN}/` : `${SITE_DOMAIN}${cleanPath}`;
  const fullTitle = title.includes('ThreatAtlas') ? title : `${title} | ThreatAtlas`;
  const ogType = type === 'article' ? 'article' : 'website';
  const robotsContent = noIndex
    ? 'noindex, nofollow'
    : 'index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1';

  const resolvedBreadcrumbs: BreadcrumbItem[] =
    breadcrumbs && breadcrumbs.length > 0
      ? breadcrumbs
      : cleanPath === '/'
        ? [{ name: 'Home', path: '/' }]
        : [
            { name: 'Home', path: '/' },
            { name: title.replace(/\s*[—|–-]\s*ThreatAtlas.*$/i, '').trim() || cleanPath.slice(1), path: cleanPath },
          ];

  const graph: Array<Record<string, unknown>> = [
    {
      '@type': 'WebPage',
      '@id': `${canonicalUrl}#webpage`,
      url: canonicalUrl,
      name: fullTitle,
      description,
      isPartOf: { '@id': `${SITE_DOMAIN}/#website` },
      about: { '@id': `${SITE_DOMAIN}/#app` },
      inLanguage: 'en-US',
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: resolvedBreadcrumbs.map((item, idx) => ({
        '@type': 'ListItem',
        position: idx + 1,
        name: item.name,
        item: normalizePath(item.path) === '/' ? `${SITE_DOMAIN}/` : `${SITE_DOMAIN}${normalizePath(item.path)}`,
      })),
    },
  ];

  if (cleanPath === '/') {
    graph.push({
      '@type': 'SoftwareApplication',
      '@id': `${SITE_DOMAIN}/#software`,
      name: 'ThreatAtlas',
      applicationCategory: 'SecurityApplication',
      operatingSystem: 'Web',
      description,
      url: `${SITE_DOMAIN}/`,
      image: DEFAULT_IMAGE,
      author: {
        '@type': 'Person',
        name: 'Lucky',
        url: 'https://github.com/lucky-om',
      },
      license: 'https://opensource.org/licenses/MIT',
      offers: {
        '@type': 'Offer',
        price: '0',
        priceCurrency: 'USD',
      },
    });
  }

  if (faq && faq.length > 0) {
    graph.push({
      '@type': 'FAQPage',
      mainEntity: faq.map((item) => ({
        '@type': 'Question',
        name: item.question,
        acceptedAnswer: {
          '@type': 'Answer',
          text: item.answer,
        },
      })),
    });
  }

  if (howTo && howTo.steps.length > 0) {
    graph.push({
      '@type': 'HowTo',
      name: howTo.name,
      description: howTo.description,
      step: howTo.steps.map((step, idx) => ({
        '@type': 'HowToStep',
        position: idx + 1,
        name: step.name,
        text: step.text,
      })),
    });
  }

  const structuredData = {
    '@context': 'https://schema.org',
    '@graph': graph,
  };

  return (
    <Helmet htmlAttributes={{ lang: 'en' }}>
      <title>{fullTitle}</title>
      <meta name="description" content={description} />
      {keywords && <meta name="keywords" content={keywords} />}
      <meta name="robots" content={robotsContent} />
      <link rel="canonical" href={canonicalUrl} />

      {/* Open Graph */}
      <meta property="og:site_name" content="ThreatAtlas" />
      <meta property="og:locale" content="en_US" />
      <meta property="og:title" content={fullTitle} />
      <meta property="og:description" content={description} />
      <meta property="og:type" content={ogType} />
      <meta property="og:url" content={canonicalUrl} />
      <meta property="og:image" content={image} />
      <meta property="og:image:alt" content={fullTitle} />
      <meta property="og:image:width" content="1200" />
      <meta property="og:image:height" content="600" />

      {/* Twitter Card */}
      <meta name="twitter:card" content="summary_large_image" />
      <meta name="twitter:site" content="@threatatlas" />
      <meta name="twitter:creator" content="@threatatlas" />
      <meta name="twitter:title" content={fullTitle} />
      <meta name="twitter:description" content={description} />
      <meta name="twitter:image" content={image} />
      <meta name="twitter:image:alt" content={fullTitle} />

      {/* Structured Data (SEO + AEO + GEO) */}
      <script type="application/ld+json">{JSON.stringify(structuredData)}</script>
    </Helmet>
  );
};
