import { readFileSync } from 'node:fs'
import { defineConfig } from 'vitepress'

const repo = 'https://github.com/matinfo-tech/pii-airlock'
const site = 'https://pii-airlock.matinfo.tech'
// Single source of truth for the version shown in the nav.
const version =
  readFileSync(new URL('../../pii_scrub/__init__.py', import.meta.url), 'utf-8').match(
    /__version__\s*=\s*"([^"]+)"/,
  )?.[1] ?? ''

export default defineConfig({
  title: 'pii-airlock',
  description: 'Keep real personal data out of your AI prompts. Local, reversible, no cloud.',
  // Served from https://pii-airlock.matinfo.tech/ (custom domain, root path)
  base: '/',
  cleanUrls: true,
  lastUpdated: true,
  head: [
    ['link', { rel: 'icon', href: '/logo.svg' }],
    ['meta', { name: 'theme-color', content: '#0f766e' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'pii-airlock' }],
    ['meta', { property: 'og:image', content: `${site}/og.png` }],
    ['meta', { property: 'og:image:width', content: '1280' }],
    ['meta', { property: 'og:image:height', content: '640' }],
    ['meta', { property: 'og:image:alt', content: 'pii-airlock: keep real personal data out of your AI prompts' }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:image', content: `${site}/og.png` }],
  ],
  sitemap: { hostname: `${site}/` },
  // Per-page og:title / og:description / og:url, so shared deep links read well.
  transformHead({ pageData, siteData }) {
    const path = pageData.relativePath.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
    const title = pageData.frontmatter.title ?? pageData.title
    const description = pageData.frontmatter.description || pageData.description || siteData.description
    return [
      ['meta', { property: 'og:title', content: title ? `${title} | pii-airlock` : 'pii-airlock' }],
      ['meta', { property: 'og:description', content: description }],
      ['meta', { property: 'og:url', content: `${site}/${path}` }],
    ]
  },

  themeConfig: {
    logo: '/logo.svg',
    nav: [
      { text: 'Get started', link: '/use/pick-your-setup' },
      { text: 'Help', link: '/guide/troubleshooting' },
      {
        text: 'Advanced',
        items: [
          { text: 'Commands', link: '/reference/commands' },
          { text: 'Settings', link: '/reference/settings' },
          { text: 'What it detects', link: '/reference/detected-types' },
          { text: 'Data handling', link: '/reference/data-handling' },
          { text: 'Glossary', link: '/reference/glossary' },
        ],
      },
      {
        text: `v${version}`,
        items: [
          { text: 'Changelog', link: `${repo}/blob/main/CHANGELOG.md` },
          { text: 'Releases', link: `${repo}/releases` },
          { text: 'Contributing', link: `${repo}/blob/main/CONTRIBUTING.md` },
        ],
      },
    ],
    sidebar: [
      {
        text: 'Start here',
        items: [
          { text: 'What is pii-airlock?', link: '/guide/what-is-it' },
          { text: 'Pick your setup', link: '/use/pick-your-setup' },
          { text: 'Install', link: '/guide/install' },
          { text: 'Quick start (5 minutes)', link: '/guide/quick-start' },
          { text: 'Quick start: the gateway', link: '/guide/quick-start-gateway' },
          { text: 'Check that it works', link: '/guide/check-it-works' },
        ],
      },
      {
        text: 'Everyday use',
        items: [
          { text: 'Clean a file or some text', link: '/use/files-and-text' },
          { text: 'Tell it what is sensitive', link: '/customize/allow-and-deny' },
          { text: 'Safety and limits', link: '/guide/safety' },
          { text: 'Troubleshooting', link: '/guide/troubleshooting' },
          { text: 'FAQ', link: '/guide/faq' },
        ],
      },
      {
        text: 'Advanced: your tools in depth',
        collapsed: true,
        items: [
          { text: 'Claude Code', link: '/use/claude-code' },
          { text: 'GitHub Copilot', link: '/use/copilot' },
          { text: 'Other AI apps and SDKs', link: '/use/gateway' },
        ],
      },
      {
        text: 'Advanced: make it yours',
        collapsed: true,
        items: [
          { text: 'Choose what happens', link: '/customize/actions' },
          { text: 'Placeholders explained', link: '/customize/placeholders' },
          { text: 'Add a language', link: '/customize/languages' },
          { text: 'The policy file and trust', link: '/customize/policy-file' },
        ],
      },
      {
        text: 'Advanced: reference',
        collapsed: true,
        items: [
          { text: 'Commands', link: '/reference/commands' },
          { text: 'Settings', link: '/reference/settings' },
          { text: 'What it detects', link: '/reference/detected-types' },
          { text: 'Detection quality', link: '/reference/detection-quality' },
          { text: 'Data handling', link: '/reference/data-handling' },
          { text: 'Install, advanced', link: '/reference/install-advanced' },
          { text: 'Glossary', link: '/reference/glossary' },
        ],
      },
    ],
    socialLinks: [{ icon: 'github', link: repo }],
    search: { provider: 'local' },
    editLink: {
      pattern: `${repo}/edit/main/docs/:path`,
      text: 'Suggest a change to this page',
    },
    outline: { level: [2, 3], label: 'On this page' },
    footer: {
      message: 'Released under the MIT License.',
      copyright: 'Matinfo',
    },
  },
})
