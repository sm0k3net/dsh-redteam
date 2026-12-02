/**
 * Dependency-free PDF 1.4 writer for Red Team reports.
 *
 * The writer embeds a TrueType font (DejaVuSans by default) as a Type0 /
 * CIDFontType2 font with Identity-H encoding, a ToUnicode CMap (so text is
 * extractable with pdftotext), widths taken from `hmtx`, and full Cyrillic
 * coverage. Pages are A4 with fixed margins, wrapped text, page numbers, and
 * support for headings, paragraphs, list items, code blocks, tables, PNG
 * images and page breaks. No external packages: Node builtins only.
 */

import { createHash } from 'node:crypto'
import fs from 'node:fs'
import zlib from 'node:zlib'
import { dict, fmt, normalizeLang } from './report-i18n.js'

export const PDF_FONT_PATH = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'

const PAGE_WIDTH = 595.28
const PAGE_HEIGHT = 841.89
const MARGIN = 56.7
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN * 2
const DEFAULT_TEXT_COLOR = '0.10 0.10 0.10'

/* ----------------------------- byte helpers ------------------------------ */

function u8(buf, off) {
  return buf[off] ?? 0
}

function u16(buf, off) {
  if (off + 2 > buf.length) throw new Error('TrueType table is truncated')
  return buf.readUInt16BE(off)
}

function s16(buf, off) {
  if (off + 2 > buf.length) throw new Error('TrueType table is truncated')
  return buf.readInt16BE(off)
}

function u32(buf, off) {
  if (off + 4 > buf.length) throw new Error('TrueType table is truncated')
  return buf.readUInt32BE(off)
}

/** PDF number formatting: trimmed, never exponent notation. */
function num(value) {
  const rounded = Math.round(Number(value) * 1000) / 1000
  if (!Number.isFinite(rounded)) return '0'
  return String(rounded)
}

/**
 * Minimal PNG decoder for 8-bit non-interlaced images (greyscale, RGB, RGBA and
 * greyscale+alpha). Alpha is composited over white because the report pages are
 * white; returns tightly packed RGB bytes ready for a PDF image XObject.
 */
function decodePng(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 33) throw new Error('Invalid PNG image')
  if (buffer.readUInt32BE(0) !== 0x89504e47) throw new Error('Report image is not a PNG file')
  let offset = 8
  let width = 0
  let height = 0
  let bitDepth = 0
  let colorType = 0
  let interlace = 0
  const idat = []
  while (offset + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(offset)
    const type = buffer.toString('latin1', offset + 4, offset + 8)
    const data = buffer.subarray(offset + 8, offset + 8 + length)
    if (type === 'IHDR') {
      width = data.readUInt32BE(0)
      height = data.readUInt32BE(4)
      bitDepth = data[8]
      colorType = data[9]
      interlace = data[12]
    } else if (type === 'IDAT') {
      idat.push(data)
    } else if (type === 'IEND') {
      break
    }
    offset += 12 + length
  }
  if (!width || !height) throw new Error('PNG image has no dimensions')
  if (bitDepth !== 8) throw new Error(`Unsupported PNG bit depth ${bitDepth}`)
  if (interlace !== 0) throw new Error('Interlaced PNG images are not supported')
  const channels = colorType === 2 ? 3 : colorType === 6 ? 4 : colorType === 0 ? 1 : colorType === 4 ? 2 : 0
  if (!channels) throw new Error(`Unsupported PNG colour type ${colorType}`)
  const raw = zlib.inflateSync(Buffer.concat(idat))
  const stride = width * channels
  const pixels = Buffer.alloc(stride * height)
  let rawOffset = 0
  for (let y = 0; y < height; y += 1) {
    const filter = raw[rawOffset]
    rawOffset += 1
    const rowStart = y * stride
    for (let x = 0; x < stride; x += 1) {
      const rawByte = raw[rawOffset + x] ?? 0
      const left = x >= channels ? pixels[rowStart + x - channels] : 0
      const up = y > 0 ? pixels[rowStart - stride + x] : 0
      const upLeft = y > 0 && x >= channels ? pixels[rowStart - stride + x - channels] : 0
      let value
      switch (filter) {
        case 0:
          value = rawByte
          break
        case 1:
          value = rawByte + left
          break
        case 2:
          value = rawByte + up
          break
        case 3:
          value = rawByte + ((left + up) >> 1)
          break
        case 4: {
          const p = left + up - upLeft
          const pa = Math.abs(p - left)
          const pb = Math.abs(p - up)
          const pc = Math.abs(p - upLeft)
          const predictor = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft
          value = rawByte + predictor
          break
        }
        default:
          throw new Error(`Unsupported PNG filter ${filter}`)
      }
      pixels[rowStart + x] = value & 0xff
    }
    rawOffset += stride
  }
  if (channels === 3) return { width, height, rgb: pixels }
  const rgb = Buffer.alloc(width * height * 3)
  for (let index = 0; index < width * height; index += 1) {
    const source = index * channels
    const target = index * 3
    if (channels === 1 || channels === 2) {
      const grey = pixels[source]
      const alpha = channels === 2 ? pixels[source + 1] / 255 : 1
      rgb[target] = Math.round(grey * alpha + 255 * (1 - alpha))
      rgb[target + 1] = rgb[target]
      rgb[target + 2] = rgb[target]
    } else {
      const alpha = pixels[source + 3] / 255
      for (let channel = 0; channel < 3; channel += 1) {
        rgb[target + channel] = Math.round(pixels[source + channel] * alpha + 255 * (1 - alpha))
      }
    }
  }
  return { width, height, rgb }
}

function hex4(value) {
  return (Number(value) & 0xffff).toString(16).padStart(4, '0').toUpperCase()
}

/** UTF-16BE hex payload without the BOM. */
function utf16Hex(codePoint) {
  let cp = Number(codePoint)
  if (!Number.isFinite(cp) || cp < 0) cp = 0xfffd
  if (cp <= 0xffff) return hex4(cp)
  const rest = cp - 0x10000
  return `${hex4(0xd800 + (rest >> 10))}${hex4(0xdc00 + (rest & 0x3ff))}`
}

/** A PDF text string literal as a hex UTF-16BE string with a BOM. */
function pdfUnicodeString(value) {
  let hex = 'FEFF'
  for (const ch of String(value ?? '')) hex += utf16Hex(ch.codePointAt(0))
  return `<${hex}>`
}

/* ----------------------------- font parsing ------------------------------ */

function tableDirectory(buf) {
  if (buf.length < 12) throw new Error('PDF font file is truncated')
  const version = u32(buf, 0)
  if (version !== 0x00010000 && version !== 0x74727565 && version !== 0x4f54544f) {
    throw new Error('PDF font file is not a TrueType/OpenType font')
  }
  const count = u16(buf, 4)
  const tables = new Map()
  for (let i = 0; i < count; i += 1) {
    const record = 12 + i * 16
    if (record + 16 > buf.length) break
    const tag = buf.toString('latin1', record, record + 4)
    tables.set(tag, { offset: u32(buf, record + 8), length: u32(buf, record + 12) })
  }
  return tables
}

function parseCmapFormat4(buf, base) {
  const map = new Map()
  const segCount = u16(buf, base + 6) / 2
  const endOffset = base + 14
  const startOffset = endOffset + 2 * segCount + 2
  const deltaOffset = startOffset + 2 * segCount
  const rangeOffset = deltaOffset + 2 * segCount
  for (let i = 0; i < segCount; i += 1) {
    const end = u16(buf, endOffset + i * 2)
    const start = u16(buf, startOffset + i * 2)
    const delta = u16(buf, deltaOffset + i * 2)
    const range = u16(buf, rangeOffset + i * 2)
    const rangePosition = rangeOffset + i * 2
    if (start > end) continue
    for (let cp = start; cp <= end; cp += 1) {
      if (cp === 0xffff) continue
      let glyph = 0
      if (range === 0) {
        glyph = (cp + delta) & 0xffff
      } else {
        const address = rangePosition + range + (cp - start) * 2
        if (address + 2 > buf.length) continue
        glyph = u16(buf, address)
        if (glyph !== 0) glyph = (glyph + delta) & 0xffff
      }
      if (glyph !== 0) map.set(cp, glyph)
    }
  }
  return map
}

function parseCmapFormat12(buf, base) {
  const map = new Map()
  const groups = u32(buf, base + 12)
  for (let i = 0; i < groups; i += 1) {
    const offset = base + 16 + i * 12
    if (offset + 12 > buf.length) break
    const start = u32(buf, offset)
    const end = u32(buf, offset + 4)
    const glyphStart = u32(buf, offset + 8)
    if (start > end || start > 0x10ffff) continue
    const safeEnd = Math.min(end, 0x10ffff)
    for (let cp = start; cp <= safeEnd; cp += 1) map.set(cp, glyphStart + (cp - start))
  }
  return map
}

function parseUnicodeCmap(buf, table) {
  const base = table.offset
  const count = u16(buf, base + 2)
  const candidates = []
  for (let i = 0; i < count; i += 1) {
    const record = base + 4 + i * 8
    if (record + 8 > buf.length) break
    const platform = u16(buf, record)
    const encoding = u16(buf, record + 2)
    const offset = base + u32(buf, record + 4)
    if (offset + 2 > buf.length) continue
    const format = u16(buf, offset)
    let score = 0
    if (format === 12) score = platform === 3 && encoding === 10 ? 100 : platform === 0 ? 90 : 80
    else if (format === 4) score = platform === 3 && encoding === 1 ? 70 : platform === 0 ? 60 : 50
    else if (format === 6) score = 40
    if (score > 0) candidates.push({ score, offset, format })
  }
  if (candidates.length === 0) throw new Error('PDF font has no Unicode cmap subtable')
  candidates.sort((a, b) => b.score - a.score)
  const best = candidates[0]
  if (best.format === 12) return parseCmapFormat12(buf, best.offset)
  if (best.format === 4) return parseCmapFormat4(buf, best.offset)
  // Format 6: trimmed table mapping, rarely used but cheap to support.
  const first = u16(buf, best.offset + 6)
  const count6 = u16(buf, best.offset + 8)
  const map = new Map()
  for (let i = 0; i < count6; i += 1) map.set(first + i, u16(buf, best.offset + 10 + i * 2))
  return map
}

/** Parse the metrics and Unicode cmap of a TrueType font. */
export function parseTrueTypeFont(buf) {
  const tables = tableDirectory(buf)
  for (const required of ['head', 'hhea', 'hmtx', 'maxp', 'cmap']) {
    if (!tables.has(required)) throw new Error(`PDF font is missing the ${required} table`)
  }
  const head = tables.get('head')
  const hhea = tables.get('hhea')
  const hmtx = tables.get('hmtx')
  const maxp = tables.get('maxp')
  const unitsPerEm = u16(buf, head.offset + 18) || 1000
  const bbox = [
    s16(buf, head.offset + 36),
    s16(buf, head.offset + 38),
    s16(buf, head.offset + 40),
    s16(buf, head.offset + 42),
  ]
  const numGlyphs = u16(buf, maxp.offset + 4)
  const numberOfHMetrics = u16(buf, hhea.offset + 34)
  const ascent = s16(buf, hhea.offset + 4)
  const descent = s16(buf, hhea.offset + 6)
  const widths = new Array(numGlyphs).fill(0)
  let lastAdvance = 0
  for (let glyph = 0; glyph < numGlyphs; glyph += 1) {
    if (glyph < numberOfHMetrics) {
      lastAdvance = u16(buf, hmtx.offset + glyph * 4)
      widths[glyph] = lastAdvance
    } else {
      widths[glyph] = lastAdvance
    }
  }
  let italicAngle = 0
  if (tables.has('post') && tables.get('post').length >= 8) {
    italicAngle = buf.readInt32BE(tables.get('post').offset + 4) / 65536
  }
  let capHeight = 0
  let weightClass = 400
  if (tables.has('OS/2')) {
    const os2 = tables.get('OS/2')
    if (os2.length >= 6) weightClass = u16(buf, os2.offset + 4)
    if (os2.length >= 90) {
      const version = u16(buf, os2.offset)
      if (version >= 2) capHeight = s16(buf, os2.offset + 88)
    }
  }
  if (!capHeight) capHeight = Math.round(ascent * 0.7)
  const cmap = parseUnicodeCmap(buf, tables.get('cmap'))
  const scale = value => Math.round((value * 1000) / unitsPerEm)
  return {
    buffer: buf,
    unitsPerEm,
    numGlyphs,
    widths,
    cmap,
    ascent,
    descent,
    lineGap: s16(buf, hhea.offset + 8),
    bbox,
    italicAngle,
    capHeight,
    weightClass,
    scaled: {
      widths: widths.map(width => Math.max(0, scale(width))),
      bbox: bbox.map(scale),
      ascent: scale(ascent),
      descent: scale(descent),
      capHeight: scale(capHeight),
    },
  }
}

/* --------------------------- text measurement ---------------------------- */

function createFontApi(font) {
  const widthCache = new Map()
  const gidCache = new Map()
  return {
    font,
    gid(cp) {
      if (gidCache.has(cp)) return gidCache.get(cp)
      const glyph = font.cmap.get(cp) ?? 0
      gidCache.set(cp, glyph)
      return glyph
    },
    advance(cp) {
      if (widthCache.has(cp)) return widthCache.get(cp)
      const glyph = this.gid(cp)
      const width = (font.widths[glyph] ?? font.widths[0] ?? 0) / font.unitsPerEm
      widthCache.set(cp, width)
      return width
    },
    measure(text, size) {
      let total = 0
      for (const ch of String(text ?? '')) total += this.advance(ch.codePointAt(0)) * size
      return total
    },
    encode(text, usedGids) {
      let hex = ''
      for (const ch of String(text ?? '')) {
        const glyph = this.gid(ch.codePointAt(0))
        if (usedGids) usedGids.add(glyph)
        hex += hex4(glyph)
      }
      return hex
    },
  }
}

/* ------------------------------- layout ---------------------------------- */

function wrapWords(text, maxWidth, measure) {
  const clean = String(text ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/\t/g, '    ')
  const paragraphs = clean.split('\n')
  const lines = []
  for (const paragraph of paragraphs) {
    const words = paragraph.split(/\s+/).filter(Boolean)
    if (words.length === 0) {
      lines.push('')
      continue
    }
    let current = ''
    for (const word of words) {
      const candidate = current ? `${current} ${word}` : word
      if (measure(candidate) <= maxWidth) {
        current = candidate
        continue
      }
      if (current) {
        lines.push(current)
        current = ''
      }
      if (measure(word) <= maxWidth) {
        current = word
        continue
      }
      // A single long token: split it by code point.
      let chunk = ''
      for (const ch of word) {
        if (measure(chunk + ch) > maxWidth && chunk) {
          lines.push(chunk)
          chunk = ''
        }
        chunk += ch
      }
      current = chunk
    }
    if (current) lines.push(current)
  }
  return lines
}

function wrapChars(text, maxWidth, measure) {
  const clean = String(text ?? '').replace(/\r\n?/g, '\n').replace(/\t/g, '    ')
  const output = []
  for (const source of clean.split('\n')) {
    if (source === '') {
      output.push('')
      continue
    }
    let chunk = ''
    for (const ch of source) {
      if (chunk && measure(chunk + ch) > maxWidth) {
        output.push(chunk)
        chunk = ''
      }
      chunk += ch
    }
    output.push(chunk)
  }
  return output
}

/**
 * Render blocks into PDF pages.
 *
 * Block types: h1, h2, h3, p, li, code, table, pagebreak. `table.rows` is an
 * array of rows; each row is an array of cells. The first row is the header.
 */
export function layoutPdf({ blocks, title, lang = 'en', fontPath = PDF_FONT_PATH } = {}) {
  const language = normalizeLang(lang)
  const t = dict(language)
  let fontBuffer
  try {
    fontBuffer = fs.readFileSync(fontPath)
  } catch {
    throw new Error(
      `PDF font not found at ${fontPath}. Install DejaVu fonts (fonts-dejavu-core) or pass a valid fontPath.`,
    )
  }
  const font = parseTrueTypeFont(fontBuffer)
  const api = createFontApi(font)
  const usedGids = new Set()
  const pages = []
  let page = null
  let top = 0

  function newPage() {
    page = { ops: [`${DEFAULT_TEXT_COLOR} rg`], images: [] }
    pages.push(page)
    top = PAGE_HEIGHT - MARGIN
  }

  function ensure(height) {
    if (top - height < MARGIN) newPage()
  }

  function setFill(color = DEFAULT_TEXT_COLOR) {
    page.ops.push(`${color} rg`)
  }

  function drawText(text, x, baseline, size, { bold = false, color = DEFAULT_TEXT_COLOR } = {}) {
    if (!text) return
    const hex = api.encode(text, usedGids)
    setFill(color)
    if (bold) page.ops.push(`${color} RG`)
    const boldOp = bold ? '2 Tr 0.35 w ' : ''
    page.ops.push(
      `BT /F1 ${num(size)} Tf ${boldOp}${num(x)} ${num(baseline)} Td <${hex}> Tj ET`,
    )
  }

  function addLines(lines, size, { bold = false, indent = 0, color, bullet = false } = {}) {
    const lineHeight = size * 1.42
    for (let index = 0; index < lines.length; index += 1) {
      ensure(lineHeight)
      const baseline = top - size * 0.84
      if (bullet && index === 0) drawText('•', MARGIN + indent, baseline, size, { color })
      drawText(lines[index], MARGIN + indent + (bullet ? 14 : 0), baseline, size, { bold, color })
      top -= lineHeight
    }
  }

  function space(amount) {
    if (top - amount > MARGIN) top -= amount
  }

  function heading(text, size, spaceBefore, spaceAfter) {
    space(spaceBefore)
    const lines = wrapWords(text, CONTENT_WIDTH, value => api.measure(value, size))
    addLines(lines, size, { bold: true })
    space(spaceAfter)
  }

  function paragraph(text, size = 10.5) {
    const lines = wrapWords(text, CONTENT_WIDTH, value => api.measure(value, size))
    addLines(lines, size)
    space(3)
  }

  function listItem(text, size = 10.5) {
    const indent = 14
    const lines = wrapWords(text, CONTENT_WIDTH - indent, value => api.measure(value, size))
    if (lines.length === 0) return
    const lineHeight = size * 1.42
    for (let index = 0; index < lines.length; index += 1) {
      ensure(lineHeight)
      const baseline = top - size * 0.84
      if (index === 0) drawText('•', MARGIN, baseline, size)
      drawText(lines[index], MARGIN + indent, baseline, size)
      top -= lineHeight
    }
    space(1)
  }

  function codeBlock(text) {
    const size = 8.5
    const lineHeight = 11
    const pad = 5
    const sources = String(text ?? '').replace(/\r\n?/g, '\n').split('\n')
    const wrapped = []
    for (const source of sources) {
      for (const line of wrapChars(source, CONTENT_WIDTH - pad * 2, value => api.measure(value, size))) {
        wrapped.push(line)
      }
    }
    if (wrapped.length === 0) return
    let index = 0
    while (index < wrapped.length) {
      ensure(lineHeight + pad * 2)
      const available = Math.floor((top - MARGIN - pad * 2) / lineHeight)
      const take = Math.min(wrapped.length - index, Math.max(1, available))
      const height = take * lineHeight + pad * 2
      const bottom = top - height
      setFill('0.94 0.94 0.94')
      page.ops.push(`${num(MARGIN)} ${num(bottom)} ${num(CONTENT_WIDTH)} ${num(height)} re f`)
      for (let line = 0; line < take; line += 1) {
        const baseline = top - pad - size * 0.84 - line * lineHeight
        drawText(wrapped[index + line], MARGIN + pad, baseline, size, { color: '0.16 0.16 0.16' })
      }
      top -= height
      index += take
      if (index < wrapped.length) newPage()
      else space(5)
    }
  }

  function normalizeRows(rows) {
    if (!Array.isArray(rows)) return []
    return rows.map(row => {
      if (Array.isArray(row)) return row.map(cell => (cell === null || cell === undefined ? '—' : String(cell)))
      if (row && typeof row === 'object') return Object.values(row).map(cell => (cell === null || cell === undefined ? '—' : String(cell)))
      return [row === null || row === undefined ? '—' : String(row)]
    })
  }

  function table(rawRows) {
    const rows = normalizeRows(rawRows)
    if (rows.length === 0) return
    const columns = Math.max(...rows.map(row => row.length))
    if (columns === 0) return
    const size = 8.5
    const lineHeight = 10.6
    const padX = 3.5
    const padY = 3
    const normalized = rows.map(row => {
      const cells = []
      for (let column = 0; column < columns; column += 1) {
        // Keep a single cell from producing a page-tall row.
        cells.push(String(row[column] ?? '—').replace(/\r?\n/g, ' ').slice(0, 320))
      }
      return cells
    })
    const natural = new Array(columns).fill(30)
    for (const row of normalized) {
      for (let column = 0; column < columns; column += 1) {
        natural[column] = Math.max(natural[column], api.measure(row[column], size) + padX * 2)
      }
    }
    let widths = natural.slice()
    let total = widths.reduce((sum, value) => sum + value, 0)
    if (total > CONTENT_WIDTH) {
      const factor = CONTENT_WIDTH / total
      widths = widths.map(value => Math.max(28, value * factor))
      total = widths.reduce((sum, value) => sum + value, 0)
      while (total > CONTENT_WIDTH + 0.01) {
        let largest = 0
        for (let index = 1; index < widths.length; index += 1) if (widths[index] > widths[largest]) largest = index
        const overflow = total - CONTENT_WIDTH
        const reduction = Math.min(overflow, widths[largest] - 28)
        widths[largest] -= reduction
        total -= reduction
        if (reduction <= 0.01) break
      }
    }
    const layoutRows = normalized.map(row =>
      row.map((cell, column) =>
        wrapWords(cell, widths[column] - padX * 2, value => api.measure(value, size)),
      ),
    )
    const header = layoutRows[0]
    const headerHeight = Math.max(...header.map(lines => lines.length)) * lineHeight + padY * 2
    const rowHeight = row => Math.max(...row.map(lines => lines.length)) * lineHeight + padY * 2

    function drawRow(cells, height, headerRow = false) {
      const y0 = top
      if (headerRow) {
        setFill('0.90 0.92 0.95')
        page.ops.push(`${num(MARGIN)} ${num(y0 - height)} ${num(CONTENT_WIDTH)} ${num(height)} re f`)
      }
      let x = MARGIN
      for (let column = 0; column < columns; column += 1) {
        const lines = cells[column]
        for (let line = 0; line < lines.length; line += 1) {
          const baseline = y0 - padY - size * 0.84 - line * lineHeight
          drawText(lines[line], x + padX, baseline, size, { bold: headerRow })
        }
        x += widths[column]
      }
      page.ops.push(`0.72 0.72 0.72 RG 0.5 w ${num(MARGIN)} ${num(y0 - height)} m ${num(MARGIN + CONTENT_WIDTH)} ${num(y0 - height)} l S`)
      top -= height
    }

    ensure(headerHeight + lineHeight * 2)
    drawRow(header, headerHeight, true)
    for (let index = 1; index < layoutRows.length; index += 1) {
      const height = rowHeight(layoutRows[index])
      if (top - height < MARGIN) {
        newPage()
        drawRow(header, headerHeight, true)
      }
      drawRow(layoutRows[index], height)
    }
    space(6)
  }

  /**
   * Place a PNG image inside the text column and register it as a page XObject.
   * Images are scaled to the content width and never overflow the page.
   */
  function imageBlock(buffer, options = {}) {
    const decoded = decodePng(buffer)
    const requested = Number(options.width)
    const maxWidth = Number.isFinite(requested) && requested > 0 ? Math.min(CONTENT_WIDTH, requested) : CONTENT_WIDTH
    let w = maxWidth
    let h = w * (decoded.height / decoded.width)
    const maxHeight = PAGE_HEIGHT - MARGIN * 2 - 40
    if (h > maxHeight) {
      h = maxHeight
      w = h * (decoded.width / decoded.height)
    }
    ensure(h + 6)
    const name = `Im${page.images.length + 1}`
    const y = top - h
    const x = MARGIN + Math.max(0, (CONTENT_WIDTH - w) / 2)
    page.ops.push(`q ${num(w)} 0 0 ${num(h)} ${num(x)} ${num(y)} cm /${name} Do Q`)
    page.images.push({ name, decoded })
    top = y - 8
  }

  function renderBlock(block) {
    if (!block || typeof block !== 'object') return
    const type = String(block.type ?? 'p').toLowerCase()
    const text = block.text === undefined || block.text === null ? '' : String(block.text)
    switch (type) {
      case 'h1':
        heading(text, 19, 10, 4)
        break
      case 'h2':
        heading(text, 14.5, 13, 3)
        break
      case 'h3':
        heading(text, 12, 9, 2)
        break
      case 'li':
      case 'bullet':
        listItem(text)
        break
      case 'code':
        codeBlock(text)
        break
      case 'table':
        table(block.rows ?? block.data ?? [])
        break
      case 'image':
      case 'img':
        imageBlock(block.data ?? block.buffer)
        break
      case 'pagebreak':
        if (top < PAGE_HEIGHT - MARGIN - 1) newPage()
        break
      case 'p':
      default:
        paragraph(text)
        break
    }
  }

  // Cover: the report title, then a rule, then the blocks.
  newPage()
  const titleSize = 21
  const titleLines = wrapWords(title ?? t.title, CONTENT_WIDTH, value => api.measure(value, titleSize))
  addLines(titleLines, titleSize, { bold: true })
  space(6)
  page.ops.push(`0.25 0.35 0.55 RG 1.1 w ${num(MARGIN)} ${num(top)} m ${num(MARGIN + CONTENT_WIDTH)} ${num(top)} l S`)
  space(14)
  for (const block of Array.isArray(blocks) ? blocks : []) renderBlock(block)

  // Footers (page numbers, classification, engagement-independent label).
  const total = pages.length
  for (let index = 0; index < pages.length; index += 1) {
    const footerPage = pages[index]
    const label = fmt(t.pdf.page, { page: index + 1, total })
    footerPage.ops.push(`0.55 0.55 0.55 rg`)
    footerPage.ops.push(`0.80 0.80 0.80 RG 0.5 w ${num(MARGIN)} ${num(MARGIN - 16)} m ${num(MARGIN + CONTENT_WIDTH)} ${num(MARGIN - 16)} l S`)
    const size = 8
    const hex = api.encode(label, usedGids)
    const rightX = PAGE_WIDTH - MARGIN - api.measure(label, size)
    footerPage.ops.push(`BT /F1 ${num(size)} Tf ${num(rightX)} ${num(25)} Td <${hex}> Tj ET`)
    const leftText = t.pdf.confidential
    const leftHex = api.encode(leftText, usedGids)
    footerPage.ops.push(`BT /F1 ${num(size)} Tf ${num(MARGIN)} ${num(25)} Td <${leftHex}> Tj ET`)
  }

  return { font, api, fontBuffer, pages, usedGids, title: title ?? t.title, lang: language }
}

/* --------------------------- object assembly ----------------------------- */

function streamObject(dictEntries, data, { compress = true } = {}) {
  const payload = compress ? zlib.deflateSync(data) : data
  const filter = compress ? ' /Filter /FlateDecode' : ''
  const head = Buffer.from(`<< ${dictEntries}${filter} /Length ${payload.length} >>\nstream\n`, 'latin1')
  return Buffer.concat([head, payload, Buffer.from('\nendstream', 'latin1')])
}

function buildToUnicodeCMap(font, usedGids) {
  const reverse = new Map()
  for (const [cp, gid] of font.cmap.entries()) {
    const previous = reverse.get(gid)
    if (previous === undefined || cp < previous) reverse.set(gid, cp)
  }
  const entries = []
  for (const gid of [...usedGids].sort((a, b) => a - b)) {
    if (gid <= 0) continue
    const cp = reverse.get(gid)
    if (cp === undefined) continue
    entries.push(`<${hex4(gid)}> <${utf16Hex(cp)}>`)
  }
  const chunks = []
  chunks.push(
    '/CIDInit /ProcSet findresource begin',
    '12 dict begin',
    'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
    '/CMapName /Adobe-Identity-UCS def',
    '/CMapType 2 def',
    '1 begincodespacerange',
    '<0000> <FFFF>',
    'endcodespacerange',
  )
  for (let index = 0; index < entries.length; index += 100) {
    const part = entries.slice(index, index + 100)
    chunks.push(`${part.length} beginbfchar`, ...part, 'endbfchar')
  }
  chunks.push('endcmap', 'CMapName currentdict /CMap defineresource pop', 'end', 'end')
  return Buffer.from(chunks.join('\n'), 'latin1')
}

function buildPdf({ layout }) {
  const { font, pages, usedGids, title, lang } = layout
  const objects = []
  const reserve = () => {
    objects.push(null)
    return objects.length
  }
  const catalogNo = reserve()
  const pagesNo = reserve()
  const type0No = reserve()
  const cidFontNo = reserve()
  const descriptorNo = reserve()
  const fontFileNo = reserve()
  const toUnicodeNo = reserve()
  const infoNo = reserve()

  objects[fontFileNo - 1] = streamObject(
    `/Length1 ${font.buffer.length}`,
    font.buffer,
    { compress: true },
  )

  const scaled = font.scaled
  const bbox = font.scaled.bbox
  objects[descriptorNo - 1] = Buffer.from(
    `<< /Type /FontDescriptor /FontName /DejaVuSans /Flags 32 /FontBBox [${bbox.map(num).join(' ')}] /ItalicAngle ${num(font.italicAngle)} /Ascent ${num(scaled.ascent)} /Descent ${num(scaled.descent)} /CapHeight ${num(scaled.capHeight)} /StemV 80 /FontFile2 ${fontFileNo} 0 R >>`,
    'latin1',
  )

  const widths = []
  for (let glyph = 0; glyph < scaled.widths.length; glyph += 1) widths.push(String(scaled.widths[glyph]))
  objects[cidFontNo - 1] = Buffer.from(
    `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor ${descriptorNo} 0 R /DW 1000 /W [ 0 [ ${widths.join(' ')} ] ] /CIDToGIDMap /Identity >>`,
    'latin1',
  )

  const cmap = buildToUnicodeCMap(font, usedGids)
  objects[toUnicodeNo - 1] = streamObject('', cmap)

  objects[type0No - 1] = Buffer.from(
    `<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H /DescendantFonts [${cidFontNo} 0 R] /ToUnicode ${toUnicodeNo} 0 R >>`,
    'latin1',
  )

  const pageRefs = []
  for (const page of pages) {
    const pageNo = reserve()
    const contentNo = reserve()
    objects[contentNo - 1] = streamObject('', Buffer.from(page.ops.join('\n'), 'latin1'), { compress: true })
    const xobjects = []
    for (const image of page.images ?? []) {
      const imageNo = reserve()
      const decoded = image.decoded
      objects[imageNo - 1] = streamObject(
        `/Type /XObject /Subtype /Image /Width ${decoded.width} /Height ${decoded.height} /ColorSpace /DeviceRGB /BitsPerComponent 8`,
        decoded.rgb,
      )
      xobjects.push(`/${image.name} ${imageNo} 0 R`)
    }
    const resources = `<< /Font << /F1 ${type0No} 0 R >>${
      xobjects.length ? ` /XObject << ${xobjects.join(' ')} >> /ProcSet [/PDF /Text /ImageC]` : ''
    } >>`
    objects[pageNo - 1] = Buffer.from(
      `<< /Type /Page /Parent ${pagesNo} 0 R /MediaBox [0 0 ${num(PAGE_WIDTH)} ${num(PAGE_HEIGHT)}] /Resources ${resources} /Contents ${contentNo} 0 R >>`,
      'latin1',
    )
    pageRefs.push(`${pageNo} 0 R`)
  }

  objects[pagesNo - 1] = Buffer.from(
    `<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pages.length} >>`,
    'latin1',
  )
  objects[catalogNo - 1] = Buffer.from(`<< /Type /Catalog /Pages ${pagesNo} 0 R >>`, 'latin1')

  const idHash = createHash('md5')
    .update(font.buffer)
    .update(String(title))
    .update(String(lang))
    .digest('hex')
  objects[infoNo - 1] = Buffer.from(
    `<< /Title ${pdfUnicodeString(title)} /Producer (DSH Red Team PDF writer) /Creator (DSH Red Team) /Trapped /False /DocChecksum (${idHash}) >>`,
    'latin1',
  )

  const chunks = []
  let offset = 0
  const push = buffer => {
    chunks.push(buffer)
    offset += buffer.length
  }
  push(Buffer.from('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n', 'latin1'))
  const offsets = new Array(objects.length).fill(0)
  for (let index = 0; index < objects.length; index += 1) {
    if (!objects[index]) throw new Error(`PDF object ${index + 1} was not built`)
    offsets[index] = offset
    push(Buffer.from(`${index + 1} 0 obj\n`, 'latin1'))
    push(objects[index])
    push(Buffer.from('\nendobj\n', 'latin1'))
  }
  const xrefOffset = offset
  const size = objects.length + 1
  let xref = `xref\n0 ${size}\n0000000000 65535 f \n`
  for (const value of offsets) xref += `${String(value).padStart(10, '0')} 00000 n \n`
  const trailer = `trailer\n<< /Size ${size} /Root ${catalogNo} 0 R /Info ${infoNo} 0 R /ID [<${idHash}> <${idHash}>] >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  push(Buffer.from(xref, 'latin1'))
  push(Buffer.from(trailer, 'latin1'))
  return Buffer.concat(chunks)
}

/**
 * Render a PDF report.
 *
 * @param {{ title?: string, blocks?: Array<object> }} document
 * @param {{ fontPath?: string, lang?: string }} [options]
 * @returns {Buffer}
 */
export function renderPdf(document = {}, options = {}) {
  const title = document.title ?? dict(options.lang).title
  const blocks = Array.isArray(document.blocks) ? document.blocks : []
  const layout = layoutPdf({
    blocks,
    title,
    lang: options.lang,
    fontPath: options.fontPath || PDF_FONT_PATH,
  })
  return buildPdf({ layout })
}
