# Agentdog website

Vercel project root: `website`. Connect the repository on branch `main` and enable **Include source files outside of the Root Directory**. The build uses Node 24, `npm ci`, `npm run build` and the output directory `dist`. The API under `api/` refreshes the public roadmap independently of a Git push. A previous snapshot remains visible during an API outage.

From this directory, run `npm ci && npm run build && npm test`. Serve `dist/` with any static file server to preview. The build reads only the Markdown files listed in `pages.json` and fetches public GitHub issues, milestones and releases. CI uses its read-only GitHub token. Issue bodies are never rendered.

Closing a GitHub milestone triggers the Milestone build workflow on the default branch. Both native jobs must test, build and smoke-test the packaged executable before a GitHub prerelease publishes binaries, checksums and the requirements/specification/issue snapshot. Run the workflow manually with an existing milestone number to produce Actions artifacts without publishing a release. These preview archives are unsigned.
