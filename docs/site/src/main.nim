# SPDX-FileCopyrightText: 2026 Metacraft Labs / Schelling Point Labs
# SPDX-License-Identifier: Apache-2.0
## io-mon docs -- client JS mount entry.
##
## The compiled `nim js` bundle every docs page loads (via
## `ioMonDocsConfig().appScriptHref` -> `/assets/app.js`, injected in `<head>`
## by the framework's `shell.renderSecureDocumentHeadHtml`). It is strict
## PROGRESSIVE ENHANCEMENT: the SSR HTML is already a complete, navigable page
## (plain `<a>` sidebar links, default-expanded sections), and this bundle only
## ADDS live behaviour on top of the DOM the server already rendered.
##
## The wiring itself is isonim-docs' shared static client
## (`docs_client.mountStaticDocsClient`): search (including the `/io-mon`
## prefix the page names), theme switch, sidebar collapse, the phone drawer,
## `:::tabs`, and `Copy code`. This site's own `content/` is embedded at
## compile time (there is no filesystem in the browser) so the search index
## matches exactly what the server rendered. Draft pages stay out of the
## index, as they did before.

when not defined(js):
  {.error: "main.nim requires the JS backend: nim js -o:app.js src/main.nim".}

import std/[os, tables]
import core/content
import core/content_embed
import core/routes
import core/search_vm
import docs_client

const embeddedContent = embedContentDir(currentSourcePath().parentDir() / "../content")
  ## Every `.md` file under this book's own `content/` dir, embedded at
  ## compile time via the framework's generic `content_embed.embedContentDir`.

proc loadEmbeddedContentEntry(contentPath: string): ContentEntry =
  parseContentEntry(embeddedContent[contentPath], contentPath)

proc siteSearchIndex(): SearchIndex =
  ## The real, site-wide search index built from this book's own embedded
  ## content graph -- the JS-target counterpart to the SSR/SSG search index,
  ## fed from the compile-time `embeddedContent` table instead of a filesystem
  ## walk (a draft page is skipped, exactly like the SSG manifest default).
  var entries: seq[ContentEntry] = @[]
  for contentPath, raw in embeddedContent:
    let entry = parseContentEntry(raw, contentPath)
    if not entry.front.draft:
      entries.add entry
  sortContentEntries(entries)
  buildSearchIndex(buildManifestFromEntries(entries), loadEmbeddedContentEntry)

when isMainModule:
  mountStaticDocsClient(siteSearchIndex())
