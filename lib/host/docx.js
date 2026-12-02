/**
 * DOCX renderer for Red Team reports.
 *
 * Builds a standards-compliant WordprocessingML package without dependencies:
 * `[Content_Types].xml`, package/document relationships, `word/document.xml`,
 * `word/styles.xml`, `word/settings.xml`, a first-page/default header and
 * footer with PAGE/NUMPAGES fields, document properties and embedded evidence
 * screenshots.
 *
 * Design rules:
 * - output is deterministic for a given model (same bytes for same state);
 * - all text is XML-escaped; control characters are stripped;
 * - embedded images are evidence screenshots supplied by the caller as
 *   `{ id, title, caption, target, data }`, never fetched by this module;
 * - images are sized inside the A4 text column and carry alt text;
 * - long registers repeat their header row and break between rows, never in
 *   the middle of a row;
 * - the package is assembled with the shared deterministic ZIP writer.
 */

import { dict } from './report-i18n.js'
import { buildZip } from './evidence.js'

const EMU_PER_PIXEL = 9525
const A4_WIDTH_DXA = 11906
const A4_HEIGHT_DXA = 16838
const PAGE_MARGIN_DXA = 1134
const PAGE_CONTENT_WIDTH_DXA = A4_WIDTH_DXA - PAGE_MARGIN_DXA * 2
const MAX_IMAGE_WIDTH_PX = 640
const MAX_IMAGE_HEIGHT_PX = 760
const MAX_IMAGES = 24

const NS = [
  'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"',
  'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"',
  'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"',
  'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"',
  'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"',
].join(' ')

const SEVERITY_FILL = Object.freeze({
  critical: 'FDE8E8',
  high: 'FFEDD5',
  medium: 'FEF3C7',
  low: 'DBEAFE',
  info: 'E5E7EB',
})
const SEVERITY_TEXT = Object.freeze({
  critical: '9F1239',
  high: '9A3412',
  medium: '6B4600',
  low: '1E40AF',
  info: '374151',
})
const SEVERITY_STRONG = Object.freeze({
  critical: '9F1239',
  high: '9A3412',
  medium: '6B4600',
  low: '1E40AF',
  info: '374151',
})

/** Escape text for XML 1.0 and drop characters XML cannot carry. */
function esc(value) {
  return String(value ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

/** Split text into lines, keeping empty lines as spacer paragraphs. */
function linesOf(value) {
  const text = String(value ?? '')
  if (!text) return ['']
  return text.split(/\r\n|\r|\n/)
}

/** Deterministic timestamp display (no clock read inside the renderer). */
function displayWhen(value) {
  const text = String(value ?? '').trim()
  if (!text) return '—'
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(text)
  return match ? `${match[1]} ${match[2]}Z` : text
}

/** Fill `{name}` placeholders without pulling in the report formatter. */
function fmtText(template, vars = {}) {
  return String(template ?? '').replace(/\{([A-Za-z0-9_]+)\}/g, (match, key) =>
    vars[key] === undefined || vars[key] === null ? match : String(vars[key]),
  )
}

/** Build one run with optional formatting. */
function run(text, { bold = false, italic = false, mono = false, size = null, color = null, caps = false } = {}) {
  const props = []
  if (mono) props.push('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>')
  if (bold) props.push('<w:b/>')
  if (italic) props.push('<w:i/>')
  if (caps) props.push('<w:caps/>')
  if (color) props.push(`<w:color w:val="${color}"/>`)
  if (size) props.push(`<w:sz w:val="${size}"/><w:szCs w:val="${size}"/>`)
  const rPr = props.length ? `<w:rPr>${props.join('')}</w:rPr>` : ''
  return `<w:r>${rPr}<w:t xml:space="preserve">${esc(text)}</w:t></w:r>`
}

/** Build a paragraph, optionally styled, with multi-line support. */
function para(
  text,
  {
    style = null,
    bold = false,
    italic = false,
    mono = false,
    size = null,
    color = null,
    caps = false,
    align = null,
    spaceAfter = null,
    spaceBefore = null,
    keepNext = false,
    keepLines = false,
    fill = null,
    border = false,
    indent = null,
  } = {},
) {
  const pPr = []
  if (style) pPr.push(`<w:pStyle w:val="${style}"/>`)
  if (keepNext) pPr.push('<w:keepNext/>')
  if (keepLines) pPr.push('<w:keepLines/>')
  if (border) {
    pPr.push(
      '<w:pBdr><w:top w:val="single" w:sz="6" w:space="4" w:color="D8E0E8"/><w:left w:val="single" w:sz="18" w:space="8" w:color="0F1D2E"/><w:bottom w:val="single" w:sz="6" w:space="4" w:color="D8E0E8"/><w:right w:val="single" w:sz="6" w:space="4" w:color="D8E0E8"/></w:pBdr>',
    )
  }
  if (fill) pPr.push(`<w:shd w:val="clear" w:color="auto" w:fill="${fill}"/>`)
  if (spaceBefore !== null || spaceAfter !== null) {
    pPr.push(`<w:spacing${spaceBefore !== null ? ` w:before="${spaceBefore}"` : ''}${spaceAfter !== null ? ` w:after="${spaceAfter}"` : ''}/>`)
  }
  if (indent !== null) pPr.push(`<w:ind w:left="${indent}"/>`)
  if (align) pPr.push(`<w:jc w:val="${align}"/>`)
  const pPrXml = pPr.length ? `<w:pPr>${pPr.join('')}</w:pPr>` : ''
  const body = linesOf(text)
    .map((line, index) => `${index > 0 ? '<w:br/>' : ''}${run(line, { bold, italic, mono, size, color, caps })}`)
    .join('')
  return `<w:p>${pPrXml}${body}</w:p>`
}

function heading(text, level = 1, { pageBreak = false } = {}) {
  const safe = Math.max(1, Math.min(4, Number(level) || 1))
  return `<w:p><w:pPr><w:pStyle w:val="Heading${safe}"/>${pageBreak ? '<w:pageBreakBefore/>' : ''}</w:pPr>${run(
    text,
  )}</w:p>`
}

function majorHeading(text) {
  return heading(text, 1, { pageBreak: true })
}

function pageBreak() {
  return '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'
}

function rule() {
  return '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="1" w:color="C7CDD4"/></w:pBdr><w:spacing w:before="0" w:after="120"/></w:pPr></w:p>'
}

function bullet(text, level = 0) {
  return `<w:p><w:pPr><w:spacing w:after="40"/><w:ind w:left="${360 + level * 360}" w:hanging="180"/></w:pPr>${run(
    '• ',
  )}${run(text)}</w:p>`
}

function bullets(items) {
  return (items.length ? items : ['—']).map(item => bullet(String(item))).join('')
}

function codeBlock(text, { label = null } = {}) {
  if (label) {
    return `${para(label, { bold: true, size: 17, color: '4B5563', spaceBefore: 60, spaceAfter: 40 })}${para(text, {
      mono: true,
      size: 15,
      fill: 'F3F4F6',
      border: true,
      spaceAfter: 100,
    })}`
  }
  return para(text, { mono: true, size: 15, fill: 'F3F4F6', border: true, spaceAfter: 100 })
}

function caption(text) {
  return para(text, { style: 'Caption' })
}

/** Complex field; Word updates the value when the document opens. */
function field(instr, placeholder = '') {
  return `<w:p><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r><w:r><w:instrText xml:space="preserve">${esc(
    instr,
  )}</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>${esc(
    placeholder,
  )}</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>`
}

function simpleField(instr, placeholder = '') {
  return `<w:fldSimple w:instr="${esc(instr)}"><w:r><w:t>${esc(placeholder)}</w:t></w:r></w:fldSimple>`
}

/* ------------------------------- tables ---------------------------------- */

function normalizeWidths(widths, columns) {
  const raw = Array.isArray(widths) && widths.length === columns ? widths.map(Number) : Array.from({ length: columns }, () => 1)
  const total = raw.reduce((sum, value) => sum + (Number.isFinite(value) && value > 0 ? value : 1), 0) || columns
  return raw.map(value => (Number.isFinite(value) && value > 0 ? value : 1) / total)
}

function cellXml(cell, widthDxa, options) {
  const value = cell && typeof cell === 'object' ? cell : { text: cell }
  const fill = value.fill ? `<w:shd w:val="clear" w:color="auto" w:fill="${value.fill}"/>` : ''
  const color = value.color ?? options.color ?? null
  const bold = value.bold ?? options.bold ?? false
  return `<w:tc><w:tcPr><w:tcW w:w="${widthDxa}" w:type="dxa"/>${fill}<w:vAlign w:val="top"/></w:tcPr>${para(
    value.text ?? '',
    { style: 'TableText', bold, color, mono: value.mono, size: value.size ?? options.fontSize, spaceAfter: 0 },
  )}</w:tc>`
}

/**
 * Bordered table with a repeating header row, fixed layout and a caption.
 * Long cells wrap; rows never split across pages.
 */
function table(headers, rows, options = {}) {
  const columns = Math.max(headers.length, 1)
  if (!rows || rows.length === 0) return para(options.emptyText ?? '—', { color: '777777' })
  const widths = normalizeWidths(options.widths, columns)
  const dxa = widths.map(value => Math.max(300, Math.round(PAGE_CONTENT_WIDTH_DXA * value)))
  const grid = `<w:tblGrid>${dxa.map(value => `<w:gridCol w:w="${value}"/>`).join('')}</w:tblGrid>`
  const fontSize = options.fontSize ?? 17
  const headerFill = options.headerFill ?? '0F1D2E'
  const headerText = options.headerText ?? 'FFFFFF'
  const head = `<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>${headers
    .map((header, index) => cellXml(header, dxa[index], { bold: true, color: headerText, fill: headerFill, fontSize }))
    .join('')}</w:tr>`
  const body = rows
    .map((row, rowIndex) => {
      const rowFill = options.rowFills?.[rowIndex] ?? null
      return `<w:tr><w:trPr><w:cantSplit/></w:trPr>${Array.from({ length: columns }, (_, index) => {
        const cell = row[index] ?? ''
        const merged = cell && typeof cell === 'object' ? cell : { text: cell }
        return cellXml(
          { ...merged, fill: merged.fill ?? rowFill },
          dxa[index],
          { fontSize },
        )
      }).join('')}</w:tr>`
    })
    .join('')
  const captionXml = options.caption ? `<w:tblCaption w:val="${esc(options.caption)}"/>` : ''
  const descriptionXml = options.description ? `<w:tblDescription w:val="${esc(options.description)}"/>` : ''
  return `<w:tbl><w:tblPr><w:tblStyle w:val="ReportTable"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/><w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" w:firstColumn="1" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/>${captionXml}${descriptionXml}</w:tblPr>${grid}${head}${body}</w:tbl>${para('', {
    spaceAfter: 0,
  })}`
}

function metaTable(pairs, options = {}) {
  return table(
    [options.firstLabel ?? 'Field', options.secondLabel ?? 'Value'],
    pairs.map(([label, value]) => [label, value]),
    {
      widths: [34, 66],
      fontSize: options.fontSize ?? 17,
      caption: options.caption,
      headerFill: options.headerFill ?? 'E8EEF5',
      headerText: options.headerText ?? '0F1D2E',
      emptyText: options.emptyText,
    },
  )
}

/* -------------------------------- images --------------------------------- */

/** Parse PNG dimensions from the IHDR chunk. */
function pngSize(data) {
  if (!Buffer.isBuffer(data) || data.length < 24) return null
  if (data.readUInt32BE(0) !== 0x89504e47) return null
  if (data.toString('ascii', 12, 16) !== 'IHDR') return null
  const width = data.readUInt32BE(16)
  const height = data.readUInt32BE(20)
  if (!width || !height) return null
  return { width, height }
}

/** Inline drawing paragraph referencing `rId` at the given EMU size. */
function imageParagraph(rId, index, widthPx, heightPx, altText, fileName = null) {
  const scale = Math.min(1, MAX_IMAGE_WIDTH_PX / widthPx, MAX_IMAGE_HEIGHT_PX / heightPx)
  const cx = Math.max(1, Math.round(widthPx * scale)) * EMU_PER_PIXEL
  const cy = Math.max(1, Math.round(heightPx * scale)) * EMU_PER_PIXEL
  const name = fileName || `evidence-${index + 1}.png`
  return `<w:p><w:pPr><w:spacing w:before="120" w:after="60"/><w:jc w:val="center"/><w:keepNext/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="${cx}" cy="${cy}"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="${
    index + 1
  }" name="${esc(name)}" descr="${esc(altText)}"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="${
    index + 1
  }" name="${esc(name)}" descr="${esc(altText)}"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="${rId}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${cx}" cy="${cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`
}

/* ------------------------------- package --------------------------------- */

function contentTypes(hasImages) {
  const imageDefaults = hasImages
    ? '<Default Extension="png" ContentType="image/png"/><Default Extension="jpg" ContentType="image/jpeg"/><Default Extension="jpeg" ContentType="image/jpeg"/>'
    : ''
  const overrides = [
    ['/word/document.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'],
    ['/word/styles.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml'],
    ['/word/settings.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml'],
    ['/word/header1.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml'],
    ['/word/footer1.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml'],
    ['/word/header2.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml'],
    ['/word/footer2.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml'],
    ['/docProps/core.xml', 'application/vnd.openxmlformats-package.core-properties+xml'],
    ['/docProps/app.xml', 'application/vnd.openxmlformats-officedocument.extended-properties+xml'],
  ]
    .map(([part, type]) => `<Override PartName="${part}" ContentType="${type}"/>`)
    .join('')
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>${imageDefaults}${overrides}</Types>`
}

function packageRels() {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rIdCore" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rIdApp" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>`
}

function documentRels(images) {
  const fixed = [
    ['rIdStyles', 'styles', 'styles.xml'],
    ['rIdSettings', 'settings', 'settings.xml'],
    ['rIdHeader1', 'header', 'header1.xml'],
    ['rIdFooter1', 'footer', 'footer1.xml'],
    ['rIdHeader2', 'header', 'header2.xml'],
    ['rIdFooter2', 'footer', 'footer2.xml'],
  ]
    .map(
      ([id, type, target]) =>
        `<Relationship Id="${id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}"/>`,
    )
    .join('')
  const media = images
    .map(
      (image, index) =>
        `<Relationship Id="${image.rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/${
          image.name ?? `evidence-${index + 1}.png`
        }"/>`,
    )
    .join('')
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${fixed}${media}</Relationships>`
}

function stylesXml(lang) {
  const heading = (id, name, size, color, outline, extra = '') =>
    `<w:style w:type="paragraph" w:styleId="${id}"><w:name w:val="${name}"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/>${extra}<w:spacing w:before="300" w:after="120"/><w:outlineLvl w:val="${outline}"/></w:pPr><w:rPr><w:b/><w:color w:val="${color}"/><w:sz w:val="${size}"/><w:szCs w:val="${size}"/></w:rPr></w:style>`
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles ${NS}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:color w:val="1F2937"/><w:sz w:val="21"/><w:szCs w:val="21"/><w:lang w:val="${esc(lang === 'ru' ? 'ru-RU' : 'en-US')}"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr></w:style>${heading(
    'Heading1',
    'heading 1',
    '34',
    '0F1D2E',
    '0',
    '<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="0F1D2E"/></w:pBdr>',
  )}${heading('Heading2', 'heading 2', '27', '17324D', '1')}${heading('Heading3', 'heading 3', '23', '0B5CAD', '2')}${heading(
    'Heading4',
    'heading 4',
    '20',
    '4B5563',
    '3',
  )}<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Subtitle"/><w:qFormat/><w:pPr><w:spacing w:after="160"/></w:pPr><w:rPr><w:b/><w:color w:val="0F1D2E"/><w:sz w:val="52"/><w:szCs w:val="52"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:rPr><w:color w:val="5B6B7C"/><w:sz w:val="26"/><w:szCs w:val="26"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Caption"><w:name w:val="Caption"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:before="40" w:after="160"/></w:pPr><w:rPr><w:i/><w:color w:val="5B6B7C"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="TableText"><w:name w:val="Table Text"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr><w:rPr><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="TOCHeading"><w:name w:val="TOC Heading"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="200"/></w:pPr><w:rPr><w:b/><w:color w:val="0F1D2E"/><w:sz w:val="36"/><w:szCs w:val="36"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Header"><w:name w:val="header"/><w:basedOn w:val="Normal"/><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="2" w:color="C7CDD4"/></w:pBdr><w:spacing w:after="0"/></w:pPr><w:rPr><w:color w:val="5B6B7C"/><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Footer"><w:name w:val="footer"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="0"/></w:pPr><w:rPr><w:color w:val="5B6B7C"/><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr></w:style><w:style w:type="table" w:styleId="ReportTable"><w:name w:val="Report Table"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="C7CDD4"/><w:left w:val="single" w:sz="4" w:color="C7CDD4"/><w:bottom w:val="single" w:sz="4" w:color="C7CDD4"/><w:right w:val="single" w:sz="4" w:color="C7CDD4"/><w:insideH w:val="single" w:sz="4" w:color="C7CDD4"/><w:insideV w:val="single" w:sz="4" w:color="C7CDD4"/></w:tblBorders><w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>`
}

function settingsXml() {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings ${NS}><w:zoom w:percent="100"/><w:defaultTabStop w:val="720"/><w:updateFields w:val="true"/><w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>`
}

function headerXml(title, engagementId, classification, company, version) {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr ${NS}><w:p><w:pPr><w:pStyle w:val="Header"/><w:tabs><w:tab w:val="right" w:pos="${PAGE_CONTENT_WIDTH_DXA}"/></w:tabs></w:pPr>${run(
    [company, title, engagementId].filter(Boolean).join(' · '),
  )}<w:r><w:tab/></w:r>${run(
    [classification, version].filter(Boolean).join(' · '),
    { bold: true },
  )}</w:p></w:hdr>`
}

function footerXml(pageTemplate, engagementId, classification, version) {
  const [before, after] = String(pageTemplate ?? 'Page {page} of {total}').split('{page}')
  const [middle, tail] = String(after ?? '').split('{total}')
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr ${NS}><w:p><w:pPr><w:pStyle w:val="Footer"/><w:tabs><w:tab w:val="right" w:pos="${PAGE_CONTENT_WIDTH_DXA}"/></w:tabs></w:pPr>${run(
    [engagementId, classification, version].filter(Boolean).join(' · '),
  )}<w:r><w:tab/></w:r>${run(before)}${simpleField(' PAGE ', '1')}${run(middle)}${simpleField(
    ' NUMPAGES ',
    '1',
  )}${run(tail)}</w:p></w:ftr>`
}

function emptyHeaderFooterXml(tag) {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:${tag} ${NS}><w:p><w:pPr><w:spacing w:after="0"/></w:pPr></w:p></w:${tag}>`
}

function coreProps(model, t) {
  const created = /^\d{4}-\d{2}-\d{2}T/.test(String(model.generatedAt ?? ''))
    ? String(model.generatedAt)
    : '1970-01-01T00:00:00Z'
  const title = `${t.title} — ${model.engagement?.name ?? ''}`.trim()
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>${esc(
    title,
  )}</dc:title><dc:subject>${esc(model.meta?.classification ?? t.classification)}</dc:subject><dc:creator>${esc(
    t.generator,
  )}</dc:creator><cp:lastModifiedBy>${esc(t.generator)}</cp:lastModifiedBy><cp:keywords>${esc(
    `red team, PTES, OWASP, WSTG, ${model.engagement?.id ?? ''}`,
  )}</cp:keywords><dc:description>${esc(model.meta?.subtitle ?? t.subtitle)}</dc:description><dcterms:created xsi:type="dcterms:W3CDTF">${esc(
    created,
  )}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">${esc(created)}</dcterms:modified></cp:coreProperties>`
}

function appProps(t) {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><Application>${esc(
    t.generator,
  )}</Application><DocSecurity>0</DocSecurity><ScaleCrop>false</ScaleCrop><Company>${esc(
    t.generator,
  )}</Company><AppVersion>1.0</AppVersion></Properties>`
}

/* ------------------------------- renderer -------------------------------- */

/** Bordered placeholder box that is easy to replace with a real logo in Word. */
function logoBox(t, logoRid, logoData, branding) {
  const borders = ['top', 'left', 'bottom', 'right']
    .map(side => `<w:${side} w:val="dashed" w:sz="12" w:space="4" w:color="9AA5B1"/>`)
    .join('')
  let inner
  if (logoRid && logoData) {
    const size = pngSize(logoData) ?? { width: 240, height: 80 }
    inner = imageParagraph(logoRid, 900, size.width, size.height, branding?.logo || t.branding.logo)
  } else {
    inner = para(branding?.logo || '[COMPANY LOGO]', {
      bold: true,
      align: 'center',
      color: '334155',
      size: 22,
      mono: true,
      spaceBefore: 140,
      spaceAfter: 140,
    })
  }
  return `<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>${borders}</w:tblBorders></w:tblPr><w:tblGrid><w:gridCol w:w="${PAGE_CONTENT_WIDTH_DXA}"/></w:tblGrid><w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr><w:tcW w:w="${PAGE_CONTENT_WIDTH_DXA}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/><w:vAlign w:val="center"/></w:tcPr>${inner}</w:tc></w:tr></w:tbl>${para(
    '',
    { spaceAfter: 160 },
  )}`
}

function coverPage(model, t, engagement, branding, logoRid, logoData) {
  const draft = model.draft
    ? para(t.draftBanner, { bold: true, color: '92400E', fill: 'FEF3C7', border: true, spaceBefore: 160, spaceAfter: 160 })
    : ''
  return `${para(branding.effectiveClassification || t.classification, {
    bold: true,
    color: 'FFFFFF',
    fill: '0F1D2E',
    align: 'center',
    size: 18,
    spaceAfter: 220,
  })}
${logoBox(t, logoRid, logoData, branding)}
${para(branding.companyName, { bold: true, color: '0F1D2E', size: 24, align: 'center', spaceAfter: 60 })}
${para(t.title, { color: '0B5CAD', bold: true, caps: true, size: 18, spaceBefore: 220, spaceAfter: 80 })}
${para(engagement.name, { style: 'Title' })}
${para(model.meta?.subtitle ?? t.subtitle, { style: 'Subtitle' })}
${rule()}
${metaTable(
  [
    [t.labels.client, engagement.client],
    [t.labels.engagementId, engagement.id],
    [t.reportDate, String(model.generatedAt ?? '').slice(0, 10)],
    [t.labels.mode, engagement.modeLabel],
    [t.labels.status, engagement.statusLabel],
    [t.branding.preparedBy, branding.preparedBy],
    [t.branding.reviewedBy, branding.reviewedBy],
    [t.branding.contact, branding.contact],
    [t.branding.website, branding.website],
    [t.branding.reportVersion, branding.reportVersion],
    [t.branding.classification, branding.effectiveClassification || t.classification],
    [t.branding.distribution, branding.effectiveDistribution || branding.distribution],
    [t.branding.reportId, branding.reportId],
  ],
  { caption: t.branding.heading, headerFill: '0F1D2E', headerText: 'FFFFFF', firstLabel: t.labels.field, secondLabel: t.labels.value },
)}
${draft}
${para(t.confidential, { color: '5B6B7C', italic: true, size: 17, spaceBefore: 200 })}`
}

/** Document control, version history, distribution and sign-off page. */
function documentControlPage(model, t, engagement, branding) {
  const reportDate = String(model.generatedAt ?? '').slice(0, 10)
  return `${heading(t.branding.documentControlHeading, 1)}
${metaTable(
  [
    [t.branding.companyName, branding.companyName],
    [t.branding.reportVersion, branding.reportVersion],
    [t.branding.classification, branding.effectiveClassification || t.classification],
    [t.branding.distribution, branding.effectiveDistribution || branding.distribution],
    [t.branding.reportId, branding.reportId],
    [t.branding.authorizationDate, branding.authorizationDate],
    [t.branding.clientSignOff, branding.clientSignOff],
    [t.labels.engagementId, engagement.id],
    [t.labels.client, engagement.client],
    [t.reportDate, reportDate],
  ],
  { caption: t.branding.documentControlHeading, headerFill: 'E8EEF5', headerText: '0F1D2E', firstLabel: t.labels.field, secondLabel: t.labels.value },
)}
${heading(t.branding.versionHistory, 2)}
${table(
  [t.branding.version, t.labels.date, t.branding.author, t.branding.change],
  [[branding.reportVersion, reportDate, branding.preparedBy, t.branding.initialIssue]],
  { widths: [16, 20, 28, 36], fontSize: 16, caption: t.branding.versionHistory },
)}
${heading(t.branding.distributionHeading, 2)}
${metaTable(
  [
    [t.branding.contact, branding.contact],
    [t.branding.website, branding.website],
    [t.branding.clientSignOff, branding.clientSignOff],
  ],
  { caption: t.branding.distributionHeading, headerFill: 'E8EEF5', headerText: '0F1D2E', firstLabel: t.labels.field, secondLabel: t.labels.value },
)}
`}

function kpiTable(t, metrics) {
  const severity = metrics.severity ?? {}
  const severityRow = ['critical', 'high', 'medium', 'low', 'info'].map(key => ({
    text: String(severity[key] ?? 0),
    fill: SEVERITY_FILL[key],
    color: SEVERITY_TEXT[key],
    bold: true,
    size: 26,
  }))
  const severityHead = ['critical', 'high', 'medium', 'low', 'info'].map(key => ({
    text: t.severity[key],
    fill: SEVERITY_STRONG[key],
    color: 'FFFFFF',
    bold: true,
  }))
  const deliveryHead = [
    { text: t.dashboard.tile.total, fill: '0F1D2E', color: 'FFFFFF', bold: true },
    { text: t.dashboard.tile.verified, fill: '0F1D2E', color: 'FFFFFF', bold: true },
    { text: t.dashboard.tile.exploited, fill: '0F1D2E', color: 'FFFFFF', bold: true },
    { text: t.dashboard.tile.average, fill: '0F1D2E', color: 'FFFFFF', bold: true },
    { text: t.dashboard.tile.evidence, fill: '0F1D2E', color: 'FFFFFF', bold: true },
  ]
  const deliveryRow = [
    { text: String(metrics.total ?? 0), bold: true, size: 26 },
    { text: String(metrics.verified ?? 0), bold: true, size: 26, color: '166534' },
    { text: String(metrics.exploited ?? 0), bold: true, size: 26, color: '9F1239' },
    {
      text: metrics.averageCvss === null || metrics.averageCvss === undefined ? '—' : Number(metrics.averageCvss).toFixed(1),
      bold: true,
      size: 26,
    },
    { text: String(metrics.evidence?.count ?? 0), bold: true, size: 26 },
  ]
  return `${table(severityHead, [severityRow], { widths: [20, 20, 20, 20, 20], fontSize: 18, caption: t.dashboard.severityMix })}${table(
    deliveryHead,
    [deliveryRow],
    { widths: [20, 20, 20, 20, 20], fontSize: 18, caption: t.dashboard.heading },
  )}`
}

function barText(share, width = 14) {
  const bounded = Math.max(0, Math.min(100, Number(share) || 0))
  const filled = Math.round((bounded / 100) * width)
  return `${'█'.repeat(filled)}${'░'.repeat(Math.max(0, width - filled))}`
}

/** Severity table with native cells and shaded/text data bars. */
function severityChartTable(t, chart) {
  const rows = chart?.rows ?? []
  const total = chart?.total ?? 0
  const header = [t.labels.severity, t.labels.cvss, t.labels.count, t.charts.share, t.charts.bar].map(text => ({
    text,
    fill: '0F1D2E',
    color: 'FFFFFF',
    bold: true,
  }))
  return table(
    header,
    rows.map(row => [
      {
        text: row.key === 'none' ? t.charts.none : t.severity[row.key],
        fill: SEVERITY_FILL[row.key] ?? SEVERITY_FILL.info,
        color: SEVERITY_TEXT[row.key] ?? SEVERITY_TEXT.info,
        bold: true,
      },
      t.severityRange[row.key] ?? '',
      { text: String(row.count), bold: true, size: 20 },
      `${row.share}%`,
      { text: barText(row.share), mono: true },
    ]),
    { widths: [18, 16, 10, 12, 44], fontSize: 15, caption: t.charts.severityHeading },
  ) + caption(fmtText(t.charts.severityNote, {})) + caption(`${t.charts.total}: ${total}`)
}

/** CVSS v3.1 / NIST severity scale with per-band counts. */
function cvssScaleTable(t, bands) {
  const rows = bands?.rows ?? []
  return table(
    [t.charts.band, t.charts.range, t.charts.findings, t.charts.share, t.charts.bar],
    rows.map(band => [
      band.key === 'none' ? t.charts.none : t.severity[band.key],
      band.range,
      String(band.count),
      `${band.share}%`,
      { text: barText(band.share), mono: true },
    ]),
    { widths: [20, 16, 12, 12, 40], fontSize: 15, caption: t.charts.cvssHeading },
  ) + caption(t.charts.cvssNote) + caption(`${t.labels.total}: ${bands?.total ?? 0}. ${t.charts.unscored}: ${bands?.unscored ?? 0}.`)
}

/** Coverage summary table (phase, WSTG, evidence). */
function coverageTable(t, metrics) {
  return table(
    [t.charts.metric, t.charts.value],
    [
      [
        t.charts.phaseCoverage,
        fmtText(t.charts.ratio, {
          done: metrics?.phase?.done ?? 0,
          total: metrics?.phase?.total ?? 0,
          percent: metrics?.phase?.percent ?? 0,
        }),
      ],
      [
        t.charts.wstgCoverage,
        `${metrics?.wstg?.count ?? 0}${
          metrics?.wstg?.percent === null || metrics?.wstg?.percent === undefined ? '' : ` · ${metrics.wstg.percent}%`
        }`,
      ],
      [
        t.charts.evidenceCoverage,
        fmtText(t.charts.evidenceRatio, {
          withEvidence: metrics?.evidence?.findingsWithEvidence ?? 0,
          total: metrics?.total ?? 0,
        }),
      ],
      [t.charts.evidenceRecords, String(metrics?.evidence?.count ?? 0)],
    ],
    { widths: [52, 48], fontSize: 16, caption: t.charts.coverageHeading },
  )
}

function priorityTable(t, remediation) {
  return table(
    [t.charts.priority, t.charts.findings],
    ['P1', 'P2', 'P3', 'P4'].map(priority => [priority, String(remediation?.counts?.[priority] ?? 0)]),
    { widths: [40, 60], fontSize: 16, caption: t.charts.remediationHeading },
  ) + caption(t.charts.note)
}

function owaspChecklistTable(t, compliance, total) {
  return table(
    [t.labels.family, t.labels.title, t.labels.count, t.labels.status],
    (compliance?.owasp ?? []).map(item => [
      item.id,
      item.title,
      String(item.count),
      item.statusLabel ?? t.charts.owaspStatus[item.status] ?? item.status,
    ]),
    { widths: [12, 58, 12, 18], fontSize: 15, caption: t.charts.owaspHeading },
  ) + caption(t.charts.owaspNote)
}

function findingBlock(finding, t) {
  const out = []
  out.push(heading(`${finding.displayId ?? finding.id} — ${finding.title}`, 2))
  out.push(
    table(
      [t.labels.severity, t.labels.cvss, t.finding.priority, t.labels.status],
      [
        [
          { text: finding.severityLabel ?? t.severity[finding.severity], fill: SEVERITY_FILL[finding.severity], color: SEVERITY_TEXT[finding.severity], bold: true, size: 20 },
          { text: finding.cvss === null ? t.labels.na : Number(finding.cvss).toFixed(1), fill: SEVERITY_FILL[finding.severity], color: SEVERITY_TEXT[finding.severity], bold: true, size: 20 },
          { text: `${finding.priority} · ${finding.slaLabel}`, fill: SEVERITY_FILL[finding.severity], color: SEVERITY_TEXT[finding.severity], bold: true, size: 20 },
          { text: finding.statusLabel, fill: SEVERITY_FILL[finding.severity], color: SEVERITY_TEXT[finding.severity], bold: true, size: 20 },
        ],
      ],
      { widths: [25, 25, 25, 25], fontSize: 16, headerFill: SEVERITY_STRONG[finding.severity], headerText: 'FFFFFF' },
    ),
  )
  out.push(
    metaTable(
      [
        [t.labels.id, finding.displayId ?? finding.id],
        [t.labels.asset, finding.asset || t.labels.na],
        [t.finding.endpoint, finding.endpoint || finding.asset || t.labels.na],
        [t.labels.phase, finding.phaseName],
        [t.labels.status, finding.statusLabel],
        [t.finding.retest, finding.closure === 'closed' ? t.finding.retestClosed : finding.closure === 'open' ? t.finding.retestOpen : t.finding.retestNotRecorded],
        [t.finding.confidence, finding.confidenceLabel],
        [t.labels.cwe, finding.cwe?.id ?? t.labels.notRecorded],
        [t.labels.owasp, finding.owasp?.length ? finding.owasp.join(', ') : t.labels.notRecorded],
        [t.labels.wstg, finding.wstg?.length ? finding.wstg.join(', ') : t.labels.notRecorded],
        [t.labels.toolRun, finding.toolRunId || t.labels.notRecorded],
        [t.finding.evidenceLinked, String(finding.evidenceCount ?? 0)],
      ],
      { caption: t.finding.status, headerFill: 'E8EEF5', headerText: '0F1D2E', firstLabel: t.labels.field, secondLabel: t.labels.value },
    ),
  )
  if (finding.validation) {
    out.push(heading(t.finding.validation, 3))
    out.push(para(`${t.finding.validationVerdict}: ${finding.validation.verdict}${finding.validation.confidence === null ? '' : ` (${Math.round(finding.validation.confidence * 100)}%)`}${finding.validation.cwe ? ` · ${finding.validation.cwe}` : ''}`))
    if (finding.validation.checks.length) {
      out.push(table([t.finding.validationChecks, t.labels.value], finding.validation.checks.map(check => [check.ok ? '✓' : '✗', `${check.label}${check.detail ? ` — ${check.detail}` : ''}`]), { widths: [10, 90], fontSize: 16 }))
    }
  }
  if (finding.cvssVector) {
    out.push(heading(t.cvss.heading, 3))
    out.push(para(finding.cvssVector, { mono: true, size: 17, color: '4B5563', spaceAfter: 80 }))
    if (finding.cvssBreakdown?.length) {
      out.push(
        table(
          [t.cvss.metric, t.cvss.value],
          finding.cvssBreakdown.map(metric => [
            `${metric.key} — ${metric.label}`,
            `${metric.valueLabel} (${metric.value})`,
          ]),
          { widths: [48, 52], fontSize: 16, caption: t.cvss.heading },
        ),
      )
    }
    out.push(caption(t.cvss.note))
  }
  out.push(heading(t.finding.observation, 3))
  out.push(para(finding.detail || t.labels.notRecorded))
  out.push(heading(t.labels.businessImpact ?? t.finding.impact, 3))
  out.push(para(finding.impact || t.labels.notRecorded))
  out.push(heading(t.finding.reproduction, 3))
  if (finding.evidence?.command) out.push(codeBlock(finding.evidence.command, { label: t.labels.command }))
  if (finding.evidence?.excerpt) out.push(codeBlock(finding.evidence.excerpt))
  if (!finding.evidence?.command && !finding.evidence?.excerpt) out.push(para(t.labels.notRecorded, { color: '777777' }))
  out.push(
    para(
      [
        finding.evidence?.toolRunId ? `${t.labels.toolRun}: ${finding.evidence.toolRunId}` : '',
        finding.evidence?.exitCode !== null && finding.evidence?.exitCode !== undefined
          ? `${t.labels.exitCode}: ${finding.evidence.exitCode}`
          : '',
        finding.evidence?.target ? `${t.labels.target}: ${finding.evidence.target}` : '',
      ]
        .filter(Boolean)
        .join(' · ') || t.labels.notRecorded,
      { color: '5B6B7C', size: 17 },
    ),
  )
  out.push(heading(t.labels.remediation, 3))
  out.push(para(finding.remediation || t.labels.notRecorded))
  if (finding.detection) {
    out.push(heading(t.finding.detection, 3))
    out.push(para(finding.detection))
  }
  out.push(heading(t.labels.references, 3))
  out.push(
    bullets(
      (finding.references ?? []).slice(0, 12).map(reference =>
        reference.url ? `${reference.title} — ${reference.url}` : reference.title,
      ),
    ),
  )
  out.push(rule())
  return out.join('')
}

/**
 * Render one report model as a DOCX package.
 *
 * @param {object} model report model from `buildReportModel`
 * @param {{images?: Array<{id:string,title:string,caption?:string,target?:string,data:Buffer}>}} [options]
 * @returns {Buffer}
 */
/** Decode a base64 image data URI (logo) into a Buffer. */
function decodeDataUri(value) {
  const match = /^data:image\/[a-z0-9.+-]+;base64,(.+)$/i.exec(String(value ?? ''))
  if (!match) return null
  try {
    return Buffer.from(match[1], 'base64')
  } catch {
    return null
  }
}

/** Client evidence tables show friendly finding ids only, never raw node ids. */
function evidenceFindingIds(item, model) {
  if (Array.isArray(item?.findingLinks)) return item.findingLinks.map(link => link.id)
  const byId = new Map((model.findings ?? []).map(finding => [finding.id, finding.displayId ?? finding.id]))
  const ids = []
  for (const nodeId of item?.linkIds ?? []) {
    const id = byId.get(nodeId)
    if (id && !ids.includes(id)) ids.push(id)
  }
  return ids.sort()
}

/**
 * Render one report model as a DOCX package.
 *
 * Client reports carry no internal process material: the phase timeline, tool
 * commands, approvals and audit trail are only written when the model was
 * built with `includeInternal: true`.
 *
 * @param {object} model report model from `buildReportModel`
 * @param {{images?: Array<{id:string,title:string,caption?:string,target?:string,data:Buffer}>}} [options]
 * @returns {Buffer}
 */
export function renderDocx(model, options = {}) {
  const t = dict(model.lang)
  const allSections = [
    'summary',
    'scope',
    'methodology',
    'risk',
    'findings',
    'evidence',
    'compliance',
    'tools',
    'template',
    'narrative',
    'simulation',
    'audit',
  ]
  const clientSections = ['summary', 'scope', 'methodology', 'risk', 'findings', 'evidence', 'compliance', 'tools', 'template']
  const sections = Array.isArray(model.sections)
    ? model.sections
    : model.includeInternal
      ? allSections
      : clientSections
  const engagement = model.engagement ?? {}
  const branding = model.branding ?? {
    companyName: 'DSH Red Team',
    preparedBy: 'DSH Red Team',
    reviewedBy: 'DSH Red Team',
    contact: 'security@example.com',
    website: 'https://example.com',
    reportVersion: '1.0',
    classification: t.classification,
    distribution: t.disclaimer.distribution,
    clientSignOff: 'Client representative',
    authorizationDate: String(model.generatedAt ?? '').slice(0, 10),
    reportId: String(engagement.id ?? '') || t.labels.na,
    logo: '[COMPANY LOGO]',
    effectiveClassification: model.meta?.classification ?? t.classification,
    effectiveDistribution: model.authorization?.distribution ?? t.disclaimer.distribution,
    tokens: [],
  }
  const summary = model.summary ?? {}
  const severityCounts = model.metrics?.severity ?? summary.counts ?? {}
  const severityTotal = Number(model.metrics?.total ?? summary.total ?? 0)
  const metrics = model.metrics ?? {
    severity: severityCounts,
    total: severityTotal,
    verified: summary.verified ?? 0,
    exploited: summary.exploited ?? 0,
    averageCvss: summary.averageCvss ?? null,
    evidence: { count: model.evidence?.count ?? 0 },
    remediation: { rows: [] },
  }
  const charts = model.charts ?? {}
  const severityChart = charts.severity ?? {
    rows: ['critical', 'high', 'medium', 'low', 'info'].map(key => ({
      key,
      count: Number(severityCounts[key]) || 0,
      share: severityTotal ? Math.round(((Number(severityCounts[key]) || 0) / severityTotal) * 1000) / 10 : 0,
    })),
    total: severityTotal,
  }
  const cvssBands = charts.cvss ?? { rows: [], total: 0, unscored: 0 }
  const images = []
  const body = []

  const logoData = decodeDataUri(branding.logoDataUri)
  let logoRid = null
  if (logoData && pngSize(logoData)) {
    logoRid = 'rIdLogo'
    images.push({ rid: logoRid, data: logoData, name: 'logo.png' })
  }

  // Cover -> document control -> TOC.
  body.push(coverPage(model, t, engagement, branding, logoRid, logoData))
  body.push(pageBreak())
  body.push(documentControlPage(model, t, engagement, branding))
  body.push(pageBreak())
  body.push(para(t.contents, { style: 'TOCHeading' }))
  body.push(field(' TOC \\o "1-2" \\h \\z \\u ', t.contents))
  body.push(pageBreak())

  /* ------------------------- one-page executive summary ------------------- */
  if (sections.includes('summary')) {
    body.push(heading(t.sections.summary, 1))
    body.push(
      para(
        (t.summary.intro ?? '')
          .replace('{name}', String(engagement.name ?? ''))
          .replace('{client}', String(engagement.client ?? ''))
          .replace('{start}', summary.dateRange?.start ? displayWhen(summary.dateRange.start) : t.labels.na)
          .replace('{end}', summary.dateRange?.end ? displayWhen(summary.dateRange.end) : t.labels.na)
          .replace('{mode}', String(engagement.modeLabel ?? ''))
          .replace('{targets}', String(summary.scopeEntries ?? 0)),
      ),
    )
    const executive = model.executive ?? {}
    body.push(heading(t.executive.objectiveHeading, 2))
    if (executive.objectives?.length) body.push(bullets(executive.objectives))
    else body.push(para(executive.objectiveFallback ?? t.labels.notRecorded))
    body.push(heading(t.executive.verdictHeading, 2))
    body.push(para(executive.verdict ?? t.labels.notRecorded, { bold: true, size: 21 }))
    body.push(heading(t.executive.issuesHeading, 2))
    if (executive.topIssues?.length) {
      body.push(
        table(
          [t.labels.id, t.executive.issue, t.labels.severity, t.executive.impact],
          executive.topIssues.map(issue => [
            issue.displayId ?? issue.id,
            issue.title,
            {
              text: issue.severityLabel ?? t.severity[issue.severity],
              fill: SEVERITY_FILL[issue.severity],
              color: SEVERITY_TEXT[issue.severity],
              bold: true,
            },
            issue.impact,
          ]),
          { widths: [10, 28, 12, 50], fontSize: 14, caption: t.executive.issuesHeading },
        ),
      )
    } else {
      body.push(para(t.findings.none))
    }
    body.push(heading(t.executive.fixFirstHeading, 2))
    if (executive.fixFirst?.length) body.push(bullets(executive.fixFirst.map(item => item.text)))
    else body.push(para(t.executive.fixFirstEmpty))
    body.push(heading(t.executive.coverageHeading, 2))
    body.push(para(executive.coverageLine ?? ''))
    body.push(para(`${t.executive.limitationsHeading}: ${model.limitations || t.executive.limitationsEmpty}`))
    body.push(heading(t.executive.signoffHeading, 2))
    body.push(para(executive.signoff?.line ?? ''))
    body.push(rule())
    body.push(para(`${t.dashboard.riskIndex}: ${metrics.riskIndex ?? 0} / 100 — ${metrics.postureLabel ?? summary.postureLabel ?? t.labels.na}`))
    body.push(caption(t.dashboard.riskNote))
    body.push(
      para(
        (t.summary.countsLine ?? '')
          .replace('{total}', String(summary.total ?? 0))
          .replace('{critical}', String(severityCounts.critical ?? 0))
          .replace('{high}', String(severityCounts.high ?? 0))
          .replace('{medium}', String(severityCounts.medium ?? 0))
          .replace('{low}', String(severityCounts.low ?? 0))
          .replace('{info}', String(severityCounts.info ?? 0)),
      ),
    )
    body.push(kpiTable(t, metrics))
    if (summary.findings?.length) {
      body.push(heading(t.labels.topFindings, 2))
      body.push(
        table(
          ['#', t.labels.id, t.labels.title, t.labels.severity, t.labels.cvss, t.labels.asset],
          summary.findings.map((finding, index) => [
            String(index + 1),
            finding.displayId ?? finding.id,
            finding.title,
            {
              text: finding.severityLabel ?? t.severity[finding.severity],
              fill: SEVERITY_FILL[finding.severity],
              color: SEVERITY_TEXT[finding.severity],
              bold: true,
            },
            finding.cvss === null || finding.cvss === undefined ? t.labels.na : Number(finding.cvss).toFixed(1),
            finding.asset,
          ]),
          { widths: [5, 12, 34, 14, 9, 26], fontSize: 16, caption: t.labels.topFindings },
        ),
      )
    }
  }

  /* -------------------------------- scope -------------------------------- */
  if (sections.includes('scope')) {
    const scope = model.scope ?? {}
    const roe = scope.roe ?? {}
    body.push(majorHeading(t.sections.scope))
    body.push(para(t.scope.statement))
    body.push(para((t.scope.authorization ?? '').replace('{id}', String(engagement.id ?? ''))))
    body.push(
      metaTable(
        [
          [t.labels.roe, roe.accepted ? t.labels.yes : t.labels.no],
          [t.labels.acceptedAt, displayWhen(roe.acceptedAt)],
          [t.labels.client, roe.client ?? engagement.client ?? ''],
          [t.labels.contact, roe.contact || t.labels.notRecorded],
          [t.labels.startDate, roe.startDate || t.labels.notRecorded],
          [t.labels.endDate, roe.endDate || t.labels.notRecorded],
          [t.labels.notes, roe.notes || t.labels.notRecorded],
        ],
        { caption: t.scope.roeCard, headerFill: 'E8EEF5', headerText: '0F1D2E', firstLabel: t.labels.field, secondLabel: t.labels.value },
      ),
    )
    for (const [label, values] of [
      [t.labels.targets, scope.targets ?? []],
      [t.labels.cidrs, scope.cidrs ?? []],
      [t.labels.domains, scope.domains ?? []],
      [t.labels.exclusions, scope.exclusions ?? []],
    ]) {
      body.push(heading(`${label} (${values.length})`, 3))
      body.push(bullets(values))
    }
    body.push(caption(t.scope.exclusionNote))
    if (model.limitations) {
      body.push(heading(t.limitations.heading, 2))
      body.push(bullets(model.limitations.split(/\n+/).filter(Boolean)))
      body.push(caption(t.limitations.note))
    }
  }

  /* --------------------- methodology and severity scale ------------------- */
  if (sections.includes('methodology')) {
    const methodology = model.methodology ?? { phases: [], coverage: null }
    body.push(majorHeading(t.sections.methodology))
    body.push(para(t.methodology.intro))
    body.push(caption(t.methodology.standards))
    body.push(heading(t.charts.cvssHeading, 2))
    body.push(cvssScaleTable(t, cvssBands))
    if (model.includeInternal) {
      body.push(heading(t.methodology.timelineHeading, 2))
      body.push(
        table(
          [t.labels.phase, t.labels.status, t.labels.started, t.labels.ended, t.methodology.elapsed, t.methodology.tools],
          (methodology.phases ?? []).map(phase => [
            phase.name,
            phase.statusLabel,
            displayWhen(phase.startedAt),
            displayWhen(phase.endedAt),
            phase.elapsed ?? t.labels.na,
            phase.tools?.length ? phase.tools.join(', ') : t.methodology.noTools,
          ]),
          { widths: [18, 13, 17, 17, 11, 24], fontSize: 15, caption: t.methodology.timelineHeading },
        ),
      )
    }
    const coverage = methodology.coverage
    if (coverage) {
      body.push(heading(t.labels.coverage, 2))
      body.push(para((t.methodology.coverageLine ?? '').replace('{percent}', String(coverage.percent ?? 0))))
      const covered = (coverage.byPhase ?? []).map(item => [t.phases[item.key] ?? item.key, `${item.percent}%`])
      body.push(
        table([t.labels.phase, t.labels.percent], covered, {
          widths: [70, 30],
          fontSize: 16,
          caption: t.methodology.byPhaseNote,
        }),
      )
      if (coverage.testedWstg?.length) {
        body.push(heading(t.labels.testedWstg, 3))
        body.push(bullets(coverage.testedWstg))
      }
    } else {
      body.push(para(t.methodology.coverageNone, { color: '777777' }))
    }
  }

  /* --------------------------- risk and charts ---------------------------- */
  if (sections.includes('risk')) {
    const risk = model.risk ?? { rows: [], assets: [], averageCvss: null }
    body.push(majorHeading(t.sections.risk))
    body.push(para(t.risk.intro))
    body.push(heading(t.charts.severityHeading, 2))
    body.push(severityChartTable(t, severityChart))
    body.push(
      para(
        (t.risk.averageLine ?? '')
          .replace('{avg}', risk.averageCvss === null || risk.averageCvss === undefined ? t.labels.na : Number(risk.averageCvss).toFixed(1))
          .replace('{assets}', String(risk.assets?.length ?? 0)),
      ),
    )
    body.push(heading(t.charts.coverageHeading, 2))
    body.push(coverageTable(t, metrics))
    body.push(heading(t.charts.remediationHeading, 2))
    body.push(priorityTable(t, model.remediation))
    if (risk.assets?.length) {
      body.push(heading(t.risk.assetsHeading, 2))
      body.push(
        table(
          [t.labels.id, t.labels.title, t.labels.severity, t.labels.findings],
          risk.assets.map(asset => [
            asset.displayId ?? asset.title ?? asset.id,
            asset.title,
            {
              text: t.severity[asset.severity] ?? asset.severity,
              fill: SEVERITY_FILL[asset.severity],
              color: SEVERITY_TEXT[asset.severity],
              bold: true,
            },
            asset.displayFindingIds?.length ? asset.displayFindingIds.join(', ') : t.labels.none,
          ]),
          { widths: [20, 34, 16, 30], fontSize: 15, caption: t.risk.assetsHeading },
        ),
      )
    }
    // Attack-surface topology: a PNG is embedded when the generator supplied
    // one (DOCX has no SVG support). The caption points to the SVG/PNG exports.
    const topologyPng = Buffer.isBuffer(options.topologyPng) ? options.topologyPng : null
    if (model.topology && !model.topology.empty && topologyPng) {
      const size = pngSize(topologyPng)
      if (size) {
        const rid = 'rIdTopology'
        images.push({ rid, data: topologyPng, name: 'topology.png' })
        body.push(heading(t.topology.heading, 2))
        body.push(para(t.topology.caption))
        body.push(imageParagraph(rid, 900, size.width, size.height, t.topology.heading, 'topology.png'))
        if (model.topology.truncated) {
          body.push(
            caption(
              t.topology.truncated
                .replace('{count}', String(model.topology.truncated))
                .replace('{limit}', String(model.topology.maxNodes)),
            ),
          )
        }
        body.push(caption(t.topology.exportsNote))
      }
    }
    body.push(heading(t.risk.impactHeading, 2))
    body.push(para(t.risk.impactNote))
  }

  /* ------------------------ OWASP checklist + controls -------------------- */
  if (sections.includes('compliance')) {
    const compliance = model.compliance ?? { owasp: [], controls: [], testedWstg: [] }
    body.push(majorHeading(t.sections.compliance))
    body.push(para(t.compliance.intro))
    body.push(heading(t.charts.owaspHeading, 2))
    body.push(owaspChecklistTable(t, compliance))
    body.push(heading(`${t.frameworks.pci} / ${t.frameworks.iso}`, 2))
    if (compliance.controls?.length) {
      body.push(caption(t.compliance.controlsNote))
      body.push(
        table(
          [t.labels.framework, t.labels.control, t.labels.findings],
          compliance.controls.map(control => [control.frameworkLabel, control.control, (control.displayFindings ?? control.findings).join(', ')]),
          { widths: [24, 36, 40], fontSize: 15, caption: t.compliance.controlsNote },
        ),
      )
    } else {
      body.push(para(t.compliance.controlsEmpty, { color: '777777' }))
    }
    if (compliance.testedWstg?.length) {
      body.push(caption((t.compliance.wstgLine ?? '').replace('{count}', String(compliance.testedWstg.length))))
      body.push(bullets(compliance.testedWstg))
    }
  }

  /* ---------------------- findings, remediation, retest ------------------- */
  if (sections.includes('findings')) {
    body.push(majorHeading(t.sections.findings))
    const findings = model.findings ?? []
    if (!findings.length) {
      body.push(para(t.findings.none))
    } else {
      body.push(
        para(
          (t.findings.intro ?? '')
            .replace('{count}', String(findings.length))
            .replace('{exploited}', String(findings.filter(finding => finding.exploited).length)),
        ),
      )
      body.push(heading(t.findings.registerHeading, 2))
      body.push(
        table(
          [t.labels.id, t.labels.severity, t.labels.cvss, t.labels.asset, t.labels.status, t.labels.title],
          findings.map(finding => [
            finding.displayId ?? finding.id,
            {
              text: finding.severityLabel ?? t.severity[finding.severity],
              fill: SEVERITY_FILL[finding.severity],
              color: SEVERITY_TEXT[finding.severity],
              bold: true,
            },
            finding.cvss === null ? t.labels.na : Number(finding.cvss).toFixed(1),
            finding.asset,
            finding.statusLabel,
            finding.title,
          ]),
          { widths: [10, 13, 8, 18, 12, 39], fontSize: 15, caption: t.findings.registerHeading },
        ),
      )
      body.push(caption(t.findings.registerNote))
      body.push(heading(t.findings.detailHeading, 2))
      for (const finding of findings) body.push(findingBlock(finding, t))
    }

    const remediation = model.remediation
    body.push(heading(t.remediation.heading, 2))
    body.push(para(t.remediation.intro))
    if (remediation?.rows?.length) {
      body.push(
        table(
          [t.remediation.priority, t.remediation.sla, t.labels.id, t.labels.title, t.labels.severity, t.remediation.age, t.remediation.recordedStatus],
          remediation.rows.map(row => [
            row.priority,
            row.sla,
            row.displayId ?? row.findingId,
            row.title,
            {
              text: row.severityLabel,
              fill: SEVERITY_FILL[row.severity],
              color: SEVERITY_TEXT[row.severity],
              bold: true,
            },
            row.ageDays === null ? '—' : String(row.ageDays),
            row.statusLabel,
          ]),
          { widths: [8, 12, 10, 30, 12, 8, 20], fontSize: 14, caption: t.remediation.heading },
        ),
      )
      body.push(caption(t.remediation.targetNote))
      body.push(heading(t.remediation.retestHeading, 2))
      body.push(para(t.remediation.retestIntro))
      body.push(
        table(
          [t.labels.id, t.remediation.recordedStatus, t.remediation.closure, t.finding.evidenceLinked],
          remediation.rows.map(row => [
            row.displayId ?? row.findingId,
            row.statusLabel,
            row.closure === 'closed' ? t.remediation.closed : row.closure === 'open' ? t.remediation.open : t.remediation.notRecorded,
            String(row.evidenceCount ?? 0),
          ]),
          { widths: [20, 30, 28, 22], fontSize: 15, caption: t.remediation.retestHeading },
        ),
      )
    } else {
      body.push(para(t.remediation.noFindings, { color: '777777' }))
    }
  }

  /* --------------------------- evidence appendix -------------------------- */
  if (sections.includes('evidence') || sections.includes('audit')) {
    const evidence = model.evidence ?? { count: 0, bytes: 0, items: [] }
    body.push(majorHeading(t.evidence.heading))
    body.push(para((t.evidence.intro ?? '').replace('{count}', String(evidence.count ?? 0)).replace('{size}', String(evidence.bytes ?? 0))))
    const items = (evidence.items ?? []).slice(0, 200)
    if (items.length) {
      body.push(
        table(
          [t.labels.id, t.evidence.cols.kind, t.labels.title, t.evidence.cols.collectedAt, t.evidence.cols.sha256, t.evidence.cols.linkedFindings, t.evidence.cols.file],
          items.map(item => [
            item.id,
            t.evidence.kinds[item.kind] ?? item.kind,
            item.redacted ? `${item.title} (${t.evidence.flags.redacted})` : item.title,
            displayWhen(item.createdAt),
            item.sha256 || '—',
            evidenceFindingIds(item, model).join(', ') || t.labels.none,
            item.fileName || item.file || '—',
          ]),
          {
            widths: [8, 10, 22, 11, 22, 12, 15],
            fontSize: 12,
            caption: t.evidence.indexHeading ?? t.evidence.heading,
          },
        ),
      )
    } else {
      body.push(para(t.evidence.empty, { color: '777777' }))
    }
    const usable = (Array.isArray(options.images) ? options.images : [])
      .filter(image => Buffer.isBuffer(image?.data) && image.data.length > 0 && pngSize(image.data))
      .slice(0, MAX_IMAGES)
    if (usable.length) {
      body.push(heading(t.evidence.galleryHeading, 2))
      body.push(para(t.evidence.galleryNote))
      usable.forEach((image, index) => {
        const rid = `rIdImg${index + 1}`
        const size = pngSize(image.data)
        images.push({ rid, data: image.data, name: `evidence-${index + 1}.png` })
        const title = image.title || image.id || `Evidence ${index + 1}`
        body.push(para(`${t.labels.figure} ${index + 1} — ${title}`, { style: 'Heading3' }))
        body.push(imageParagraph(rid, index, size.width, size.height, title))
        body.push(
          caption(
            [image.id, image.target, image.sha256 ? `sha256 ${image.sha256}` : '', image.caption]
              .filter(Boolean)
              .join(' · '),
          ),
        )
      })
    }
  }

  /* ----------------------------- tool appendix ---------------------------- */
  if (sections.includes('tools')) {
    const toolRows = model.tools?.rows ?? []
    body.push(majorHeading(t.sections.tools))
    body.push(para(t.tools.intro))
    if (toolRows.length) {
      body.push(
        table(
          [t.tools.name, t.tools.runs, t.tools.failures, t.tools.phases, t.tools.firstUsed, t.tools.lastUsed],
          toolRows.map(tool => [
            tool.name,
            String(tool.runs),
            String(tool.failures),
            tool.phases.length ? tool.phases.map(phase => t.phases[phase] ?? phase).join(', ') : t.labels.na,
            displayWhen(tool.firstUsed),
            displayWhen(tool.lastUsed),
          ]),
          { widths: [18, 8, 12, 26, 18, 18], fontSize: 14, caption: t.sections.tools },
        ),
      )
    } else {
      body.push(para(t.tools.empty, { color: '777777' }))
    }
  }

  /* --------------------------- template fields ---------------------------- */
  if (sections.includes('template')) {
    body.push(majorHeading(t.branding.templateHeading))
    body.push(para(t.branding.templateWarning, { bold: true, color: '7C2D12', fill: 'FFFBEB', border: true }))
    body.push(para(t.branding.templateIntro))
    body.push(
      table(
        [t.branding.token, t.branding.currentValue, t.branding.replaceWith],
        (branding.tokens ?? []).map(entry => [
          { text: entry.token, mono: true },
          entry.value,
          t.branding.replaceHint?.[entry.key] ?? t.branding.replaceHints?.[entry.key] ?? '',
        ]),
        { widths: [22, 26, 52], fontSize: 14, caption: t.branding.templateHeading },
      ),
    )
  }

  /* ------------------------- internal process (opt-in) -------------------- */
  if (sections.includes('narrative')) {
    const narrative = model.narrative ?? { entries: [], total: 0, omitted: 0 }
    body.push(majorHeading(t.sections.narrative))
    body.push(para((t.narrative.intro ?? '').replace('{shown}', String(narrative.entries?.length ?? 0)).replace('{total}', String(narrative.total ?? 0))))
    if (narrative.omitted > 0) body.push(caption((t.narrative.omitted ?? '').replace('{count}', String(narrative.omitted))))
    if (narrative.entries?.length) {
      body.push(
        table(
          [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
          narrative.entries.map(entry => [
            displayWhen(entry.ts),
            entry.kind === 'tool' ? entry.tool ?? t.labels.tool : entry.actor,
            entry.kind === 'tool' ? t.labels.tool : entry.type,
            entry.kind === 'tool'
              ? `${entry.command ?? t.labels.na} → ${entry.status ?? t.labels.na}${entry.exitCode === null ? '' : ` (${t.labels.exitCode} ${entry.exitCode})`}`
              : entry.detail ?? '',
          ]),
          { widths: [15, 13, 12, 60], fontSize: 14, caption: t.sections.narrative },
        ),
      )
    } else {
      body.push(para(t.labels.none, { color: '777777' }))
    }
  }

  if (sections.includes('simulation')) {
    const simulation = model.simulation ?? { stages: [], steps: [], detections: [], questions: [] }
    body.push(majorHeading(t.sections.simulation))
    body.push(
      para(
        simulation.tabletop
          ? t.simulation.note
          : (t.simulation.scenarioObserved ?? '')
              .replace('{count}', String(simulation.exploitedCount ?? 0))
              .replace('{top}', String(simulation.top?.title ?? t.labels.na))
              .replace('{asset}', String(simulation.top?.asset ?? t.labels.na)),
      ),
    )
    body.push(heading(t.simulation.killChain, 2))
    body.push(
      table(
        [t.simulation.stage, t.simulation.status, t.simulation.observedEvidence],
        (simulation.stages ?? []).map(stage => [
          stage.name,
          stage.status === 'observed' ? t.simulation.observed : stage.status === 'partial' ? t.simulation.partial : t.simulation.notObserved,
          stage.evidence?.length ? stage.evidence.join('; ') : t.labels.none,
        ]),
        { widths: [20, 18, 62], fontSize: 15, caption: t.simulation.killChain },
      ),
    )
    if (simulation.steps?.length) {
      body.push(heading(t.simulation.steps, 2))
      for (const step of simulation.steps) {
        body.push(
          bullet(
            `${step.displayId ?? step.id} — ${step.title} (${step.asset}); ${t.labels.cvss} ${
              step.cvss === null ? t.labels.na : Number(step.cvss).toFixed(1)
            }; ${step.command || t.labels.na}${step.exitCode === null ? '' : ` (${t.labels.exitCode} ${step.exitCode})`}`,
          ),
        )
      }
    }
    body.push(heading(t.simulation.detections, 2))
    body.push(bullets(simulation.detections ?? []))
    body.push(heading(t.simulation.questions, 2))
    body.push(bullets(simulation.questions ?? []))
  }

  if (sections.includes('audit')) {
    const approvals = model.approvals ?? []
    const audit = model.audit ?? { entries: [], total: 0 }
    body.push(majorHeading(t.audit.appendixHeading ?? t.sections.audit))
    body.push(heading(t.labels.approvals, 2))
    body.push(para(t.audit.approvalsIntro))
    if (approvals.length) {
      body.push(
        table(
          [t.labels.id, t.labels.tool, t.labels.target, t.labels.decision, t.labels.decisionBy, t.labels.requestedAt],
          approvals.map(approval => [
            approval.id,
            approval.tool,
            approval.target || t.labels.na,
            approval.statusLabel,
            approval.resolvedBy || t.labels.na,
            displayWhen(approval.createdAt),
          ]),
          { widths: [10, 14, 22, 16, 16, 22], fontSize: 15, caption: t.labels.approvals },
        ),
      )
    } else {
      body.push(para(t.audit.approvalsEmpty, { color: '777777' }))
    }
    body.push(heading(t.audit.auditIntro, 2))
    const tail = (audit.entries ?? []).slice(-100)
    if (tail.length) {
      body.push(
        table(
          [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
          tail.map(entry => [displayWhen(entry.ts), entry.actor, entry.type, entry.detail]),
          { widths: [16, 12, 12, 60], fontSize: 13, caption: t.audit.auditIntro },
        ),
      )
      body.push(caption(t.audit.auditNote))
    } else {
      body.push(para(t.audit.noAudit, { color: '777777' }))
    }
  }

  body.push(majorHeading(t.sections.disclaimer))
  body.push(para(model.authorization?.disclaimer ?? ''))
  body.push(para(model.authorization?.roeWarning ?? '', { bold: true, color: '9F1239' }))
  body.push(
    para(
      `${engagement.id ?? ''} · ${branding.effectiveClassification || model.meta?.classification || ''} · ${
        branding.effectiveDistribution || branding.distribution || ''
      }`,
      { color: '5B6B7C', size: 17 },
    ),
  )

  const title = `${t.title} — ${engagement.name ?? ''}`.trim()
  const classification = branding.effectiveClassification || model.meta?.classification || t.classification
  const documentXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document ${NS}><w:body>${body.join('')}<w:sectPr><w:headerReference w:type="first" r:id="rIdHeader2"/><w:headerReference w:type="default" r:id="rIdHeader1"/><w:footerReference w:type="first" r:id="rIdFooter2"/><w:footerReference w:type="default" r:id="rIdFooter1"/><w:pgSz w:w="${A4_WIDTH_DXA}" w:h="${A4_HEIGHT_DXA}"/><w:pgMar w:top="${PAGE_MARGIN_DXA}" w:right="${PAGE_MARGIN_DXA}" w:bottom="${PAGE_MARGIN_DXA}" w:left="${PAGE_MARGIN_DXA}" w:header="720" w:footer="720" w:gutter="0"/><w:cols w:space="708"/><w:titlePg/><w:docGrid w:linePitch="360"/></w:sectPr></w:body></w:document>`

  const entries = [
    { name: '[Content_Types].xml', data: Buffer.from(contentTypes(images.length > 0), 'utf8') },
    { name: '_rels/.rels', data: Buffer.from(packageRels(), 'utf8') },
    { name: 'docProps/core.xml', data: Buffer.from(coreProps(model, t), 'utf8') },
    { name: 'docProps/app.xml', data: Buffer.from(appProps(t), 'utf8') },
    { name: 'word/document.xml', data: Buffer.from(documentXml, 'utf8') },
    { name: 'word/styles.xml', data: Buffer.from(stylesXml(model.lang), 'utf8') },
    { name: 'word/settings.xml', data: Buffer.from(settingsXml(), 'utf8') },
    {
      name: 'word/header1.xml',
      data: Buffer.from(
        headerXml(title, engagement.id ?? '', classification, branding.companyName, branding.reportVersion),
        'utf8',
      ),
    },
    {
      name: 'word/footer1.xml',
      data: Buffer.from(
        footerXml(t.pdf?.page, engagement.id ?? '', classification, branding.reportVersion),
        'utf8',
      ),
    },
    { name: 'word/header2.xml', data: Buffer.from(emptyHeaderFooterXml('hdr'), 'utf8') },
    { name: 'word/footer2.xml', data: Buffer.from(emptyHeaderFooterXml('ftr'), 'utf8') },
    { name: 'word/_rels/document.xml.rels', data: Buffer.from(documentRels(images), 'utf8') },
    ...images.map((image, index) => ({
      name: `word/media/${image.name ?? `evidence-${index + 1}.png`}`,
      data: image.data,
    })),
  ]
  return buildZip(entries)
}
