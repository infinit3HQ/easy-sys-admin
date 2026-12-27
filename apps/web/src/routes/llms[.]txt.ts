import { createFileRoute } from '@tanstack/react-router'
import { llmsTxt, originFrom, seoEnabled } from '#/lib/seo'
import { sourceOfferFromEnv } from '#/lib/source'

export const Route = createFileRoute('/llms.txt')({
  server: {
    handlers: {
      GET: ({ request }) => {
        if (!seoEnabled()) {
          return new Response('Not found\n', {
            status: 404,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
          })
        }
        const body = llmsTxt(originFrom(request), {
          hostedBeta: process.env.ESA_BETA_LIMITS === 'true',
          sourceUrl: sourceOfferFromEnv(process.env).url,
        })
        return new Response(body, {
          headers: {
            'content-type': 'text/plain; charset=utf-8',
            'cache-control': 'public, max-age=3600',
          },
        })
      },
    },
  },
})
