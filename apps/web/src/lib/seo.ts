import { betaLimits } from '@esa/plans'
import { createServerFn } from '@tanstack/react-start'
import type { JSX } from 'react'
import { docHref, docPathnames, docSections, getDoc } from '#/lib/docs'
import type { DocPage } from '#/lib/docs'

/** The product name in titles, structured data, and llms.txt. */
export const siteName = 'Easy Sys Admin'

/** One-sentence answer to "what is it", used in meta tags and structured data. */
export const sitePurpose =
  'Easy Sys Admin is a web app for people who administer their own Linux servers. It shows every server on one board, installs package updates, and cleans disks on a schedule.'

// Public pages a crawler may index when ESA_SEO is on. Everything else stays out.
const PUBLIC_PATHS = new Set([
  '/',
  '/privacy',
  '/terms',
  '/pricing',
  ...docPathnames,
])

export function seoEnabled(): boolean {
  return ['1', 'true', 'yes', 'on'].includes(
    (process.env.ESA_SEO ?? '').toLowerCase(),
  )
}

export const loadSeo = createServerFn({ method: 'GET' }).handler(async () =>
  seoEnabled(),
)

export function indexablePath(pathname: string): boolean {
  return (
    PUBLIC_PATHS.has(pathname) ||
    pathname === '/robots.txt' ||
    pathname === '/sitemap.xml' ||
    pathname === '/llms.txt'
  )
}

// Origin for absolute sitemap URLs. ESA_PUBLIC_URL wins. Otherwise the request host.
export function originFrom(request: Request): string {
  const configured = process.env.ESA_PUBLIC_URL
  if (configured) {
    try {
      const url = new URL(configured)
      if (url.protocol === 'http:' || url.protocol === 'https:')
        return url.origin
    } catch {
      // A bad value falls through to the request host.
    }
  }
  const url = new URL(request.url)
  const host = (request.headers.get('x-forwarded-host') ?? url.host)
    .split(',')[0]
    ?.trim()
  if (!host || /[\s/\\]/.test(host)) return url.origin
  const proto = (
    request.headers.get('x-forwarded-proto') ?? url.protocol.replace(':', '')
  )
    .split(',')[0]
    ?.trim()
  const scheme = proto === 'http' || proto === 'https' ? proto : 'https'
  return `${scheme}://${host}`
}

export function robotsTxt(seo: boolean, origin: string): string {
  if (!seo) return 'User-agent: *\nDisallow: /\n'
  const lines = [
    'User-agent: *',
    'Allow: /',
    'Disallow: /app',
    'Disallow: /api',
    'Disallow: /auth',
    'Disallow: /enroll',
    'Disallow: /login',
    'Disallow: /invite',
    'Disallow: /share',
    'Disallow: /mcp',
    'Disallow: /healthz',
  ]
  if (origin) lines.push('', `Sitemap: ${origin}/sitemap.xml`)
  return `${lines.join('\n')}\n`
}

export function sitemapXml(origin: string): string {
  const body = ['/', '/pricing', '/privacy', '/terms', ...docPathnames]
    .map((path) => `  <url><loc>${origin}${path}</loc></url>`)
    .join('\n')
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${body}\n</urlset>\n`
}

/**
 * llms.txt (https://llmstxt.org): a short Markdown summary of the site and a
 * list of the docs, for tools that read a site on behalf of a person.
 */
export function llmsTxt(
  origin: string,
  opts: { hostedBeta: boolean; sourceUrl: string },
): string {
  const lines = [
    `# ${siteName}`,
    '',
    `> ${sitePurpose} It reaches each server over SSH as a restricted \`esa\` user that can run only one helper program. Nothing from ${siteName} listens on those servers.`,
    '',
    '- The web board, the `esa` CLI, and an MCP endpoint at `/mcp` all use one HTTP API under `/api/v1`.',
    '- Managed servers run Linux on amd64 or arm64. Package updates use APT on Debian and Ubuntu, and DNF on Rocky Linux 9.',
    '- The helper never deletes Docker volumes, never removes an image a container uses, never runs `docker system prune`, and never opens a shell.',
    '- Every SSH connection pins the host key seen at enrollment. A changed key stops all work on that server until an admin accepts it.',
    '- MCP is read only until an organization owner allows changes. API tokens have scopes: `read`, `logs:read`, `actions`, `admin`.',
    `- The source is under AGPL-3.0-only: ${opts.sourceUrl}`,
  ]
  if (opts.hostedBeta) {
    lines.push(
      `- The hosted public beta at ${origin} is free. Each space can hold ${betaLimits.serversPerSpace} servers, ${betaLimits.serversTotal} in total. Nothing is charged.`,
    )
  }
  for (const section of docSections) {
    lines.push('', `## ${section.label}`, '')
    for (const item of section.items) {
      const page = getDoc(item.slug)
      if (!page) continue
      const note = page.description ? `: ${page.description}` : ''
      lines.push(`- [${page.title}](${origin}${docHref(item.slug)})${note}`)
    }
  }
  lines.push(
    '',
    '## Optional',
    '',
    `- [Plans](${origin}/pricing): Free Beta, Self-Hosted, and Managed Cloud.`,
    `- [Terms of Service](${origin}/terms)`,
    `- [Privacy Policy](${origin}/privacy)`,
  )
  return `${lines.join('\n')}\n`
}

type HeadMeta = JSX.IntrinsicElements['meta']

/**
 * A JSON-LD block for a route's head. TanStack Router renders a meta entry
 * with the key 'script:ld+json' as <script type="application/ld+json"> and
 * escapes it. The React head type lists only <meta> attributes, so cast here.
 */
function ldJson(data: Record<string, unknown>): HeadMeta {
  return { 'script:ld+json': data } as unknown as HeadMeta
}

/** JSON-LD for the landing page: the website and the software it describes. */
export function landingStructuredData(
  origin: string,
  sourceUrl: string,
): HeadMeta {
  return ldJson({
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebSite',
        '@id': `${origin}/#website`,
        url: `${origin}/`,
        name: siteName,
        alternateName: ['easy-sys-admin', 'esa'],
        inLanguage: 'en',
      },
      {
        '@type': 'SoftwareApplication',
        '@id': `${origin}/#software`,
        name: siteName,
        alternateName: 'esa',
        description: sitePurpose,
        url: `${origin}/`,
        applicationCategory: 'DeveloperApplication',
        applicationSubCategory: 'Linux server management',
        operatingSystem: 'Linux',
        isAccessibleForFree: true,
        license: 'https://www.gnu.org/licenses/agpl-3.0.html',
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        softwareHelp: { '@type': 'CreativeWork', url: `${origin}/docs` },
        featureList: [
          'Live status for every server: CPU, memory, disks, inodes, load, network, failed units, Docker',
          'Scheduled package updates in batches, security only or all, with a failure limit',
          'Scheduled cleanups of Docker build cache, VS Code server copies, and the journal',
          'Alerts by ntfy, webhook, Discord, Slack, or email',
          'Organizations with owner, admin, and viewer roles, and an audit log',
          'An HTTP API, the esa CLI, and an MCP endpoint for AI tools',
        ],
        sameAs: [sourceUrl],
      },
    ],
  })
}

/**
 * JSON-LD for one docs page: the article, its place under /docs, and the
 * question and answer pairs when the page is a FAQ.
 */
export function docStructuredData(
  page: DocPage,
  origin: string,
  faq: Array<{ question: string; answer: string }>,
): HeadMeta {
  const url = `${origin}${docHref(page.slug)}`
  const crumbs: Array<{ name: string; url: string }> = [
    { name: siteName, url: `${origin}/` },
    { name: 'Docs', url: `${origin}/docs` },
  ]
  if (page.slug) crumbs.push({ name: page.title, url })
  const graph = [
    {
      '@type': faq.length > 0 ? 'FAQPage' : 'TechArticle',
      '@id': `${url}#page`,
      url,
      headline: page.title,
      name: page.title,
      description: page.description,
      inLanguage: 'en',
      isPartOf: { '@id': `${origin}/#website` },
      about: { '@id': `${origin}/#software` },
      ...(faq.length > 0
        ? {
            mainEntity: faq.map((entry) => ({
              '@type': 'Question',
              name: entry.question,
              acceptedAnswer: { '@type': 'Answer', text: entry.answer },
            })),
          }
        : {}),
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: crumbs.map((crumb, index) => ({
        '@type': 'ListItem',
        position: index + 1,
        name: crumb.name,
        item: crumb.url,
      })),
    },
  ]
  return ldJson({ '@context': 'https://schema.org', '@graph': graph })
}
