import { z } from 'zod/v4';
import {
  decodeFileInput,
  FILE_LINKS_UNAVAILABLE,
  FILE_TYPES,
  fileReference,
  inlineImage,
  MAX_INLINE_IMAGE_BYTES,
  readStreamUpTo,
  safeFileName,
  withImages,
  type FileType,
  type InlineImage,
} from '../attachments.js';
import type { PleoClient } from '../pleo/client.js';
import { pathParam } from '../pleo/requests.js';
import { currentFileLinks, inGatewayCall } from '../pleo/scope.js';

/*
 * Receipts as files, in and out (src/attachments.ts, shared).
 *
 * In: attach_receipt (and each row of attach_receipts) takes one file as `fileName`, `contentBase64` and
 * `contentType`, the fields its catalog `file` mark names, and, as before, up to five files as base64 in `receipts`.
 * Every file is checked with decodeFileInput (strict base64, at most RECEIPT_MAX_BYTES, PDF, PNG, JPEG or HEIC by its
 * first bytes) before anything is sent. Pleo's enrichment endpoint takes the files as base64 only: no name, no type.
 *
 * Out: in the gateway, get_receipt answers with the host's short-lived link (the `fileLinks` hook, given the receipt's
 * ids) and never with Pleo's own signed link to the file; a small JPEG or PNG, or Pleo's thumbnail of the receipt, is
 * also shown as an image. When the link is opened, the gateway's openFile reads the receipt again and streams the file
 * from Pleo's file storage. Nothing is kept. On the MCP server, which has no host, get_receipt answers as Pleo does.
 */

/** The largest receipt file, in bytes (decoded). */
export const RECEIPT_MAX_BYTES = 10 * 1024 * 1024;
/** The file types Pleo takes as a receipt. */
export const RECEIPT_TYPES: readonly FileType[] = ['pdf', 'png', 'jpeg', 'heic'];
/** The most files on one card purchase per call. */
export const RECEIPT_MAX_FILES = 5;
/** The catalog's file mark of attach_receipt: the fields a host may fill with a file itself. */
export const RECEIPT_FILE_MARK = {
  field: 'contentBase64',
  nameField: 'fileName',
  typeField: 'contentType',
  maxBytes: RECEIPT_MAX_BYTES,
  types: RECEIPT_TYPES,
} as const;

/** Longer than any receipt within the limit, so the size is refused by decodeFileInput, in its words. */
const BASE64_SCHEMA_MAX = 14_000_000;

/** A receipt file as base64 in `receipts`, the older form: white space is allowed and removed. */
const receiptSchema = z.string().trim().min(16).max(BASE64_SCHEMA_MAX).regex(/^[A-Za-z0-9+/=\s]+$/, 'base64 text');

/** The receipt fields of attach_receipt and of each row of attach_receipts. */
export const receiptFileFields = {
  fileName: z.string().max(1000).optional().describe('Name of the receipt file, e.g. receipt.pdf (with contentBase64).'),
  contentBase64: z
    .string()
    .max(BASE64_SCHEMA_MAX)
    .optional()
    .describe('One receipt file as standard base64: PDF, PNG, JPEG or HEIC, at most 10 MB.'),
  contentType: z.string().max(200).optional().describe('MIME type of the file in contentBase64, e.g. application/pdf (optional).'),
  receipts: z
    .array(receiptSchema)
    .min(1)
    .max(RECEIPT_MAX_FILES)
    .optional()
    .describe('Receipt files as base64, up to 5 (the older form; contentBase64 is the same for one file).'),
};

interface ReceiptFileInput {
  fileName?: string;
  contentBase64?: string;
  contentType?: string;
  receipts?: string[];
}

/**
 * The receipt files of a call as Pleo takes them (base64), every one checked, or our own message for the first that
 * is refused. The message never repeats a file, its name or its type.
 */
export function receiptsForPleo(input: ReceiptFileInput): { ok: true; receipts: string[] } | { ok: false; message: string } {
  const rules = { maxBytes: RECEIPT_MAX_BYTES, types: RECEIPT_TYPES };
  const receipts: string[] = [];
  for (const [index, receipt] of (input.receipts ?? []).entries()) {
    const cleaned = receipt.replace(/\s+/g, '');
    const file = decodeFileInput({ fileName: 'receipt', contentBase64: cleaned }, rules);
    if (!file.ok) return { ok: false, message: `receipts[${index}]: ${file.message}` };
    // Strict base64 has one encoding per file: the checked text is the file Pleo gets.
    receipts.push(cleaned);
  }
  if (input.contentBase64 !== undefined) {
    const file = decodeFileInput(
      { fileName: input.fileName ?? '', contentBase64: input.contentBase64, ...(input.contentType ? { contentType: input.contentType } : {}) },
      rules,
    );
    if (!file.ok) return { ok: false, message: file.message };
    receipts.push(input.contentBase64);
  }
  if (receipts.length === 0) return { ok: false, message: 'Give the receipt file in contentBase64 (or in receipts).' };
  if (receipts.length > RECEIPT_MAX_FILES) return { ok: false, message: `At most ${RECEIPT_MAX_FILES} receipt files per purchase.` };
  return { ok: true, receipts };
}

/** The files of a call already checked with receiptsForPleo, as Pleo takes them: no second decoding. */
export function receiptFiles(input: ReceiptFileInput): string[] {
  return [
    ...(input.receipts ?? []).map(receipt => receipt.replace(/\s+/g, '')),
    ...(input.contentBase64 !== undefined ? [input.contentBase64] : []),
  ];
}

// ---- Out ---------------------------------------------------------------------------------------------------------

export const RECEIPT_FILE_KINDS = ['EMBED', 'ORIGINAL', 'THUMBNAIL', 'PREVIEW', 'SOURCE'] as const;

/** The input of get_receipt; the same values are the file's ids for the host's link and openFile. */
export const getReceiptInput = {
  accountingEntryId: z.string().trim().uuid(),
  receiptId: z.string().trim().uuid(),
  fileType: z
    .enum(RECEIPT_FILE_KINDS)
    .optional()
    .describe('Which file: ORIGINAL (default), SOURCE (as uploaded, before any PDF conversion), PREVIEW, THUMBNAIL or EMBED.'),
};

interface ReceiptIds {
  accountingEntryId: string;
  receiptId: string;
  fileType?: (typeof RECEIPT_FILE_KINDS)[number];
}

/** The download name when Pleo gives none: fixed, never built from a value. */
const FALLBACK_NAME = 'pleo-receipt';

const EXTENSION_OF: Readonly<Record<string, string>> = Object.freeze({
  'application/pdf': 'pdf',
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/heic': 'heic',
  'image/heif': 'heic',
  'image/gif': 'gif',
  'application/xml': 'xml',
  'text/xml': 'xml',
  'application/postscript': 'ps',
});

/** One receipt as Pleo gives it: the record (`data`), or {} when the answer has none. */
async function readReceipt(client: PleoClient, ids: ReceiptIds, fileType = ids.fileType): Promise<Record<string, unknown>> {
  const answer = await client.get<unknown>(
    `/v1/accounting-entries/${pathParam(ids.accountingEntryId)}/receipts/${pathParam(ids.receiptId)}`,
    { file_type: fileType },
  );
  const data = answer && typeof answer === 'object' ? (answer as { data?: unknown }).data : undefined;
  return data && typeof data === 'object' && !Array.isArray(data) ? (data as Record<string, unknown>) : {};
}

/** The receipt's type and size as Pleo gives them, and a name for the download (Pleo has none). */
function fileMetadata(receipt: Record<string, unknown>): { fileName: string; contentType: string; sizeBytes?: number } {
  const given = typeof receipt.mimeType === 'string' ? receipt.mimeType.trim().toLowerCase() : '';
  const contentType = given !== '' && given !== 'unknown' && /^[a-z]+\/[a-z0-9.+-]+$/.test(given) ? given : 'application/octet-stream';
  const extension = EXTENSION_OF[contentType];
  const size = receipt.sizeInBytes;
  return {
    fileName: safeFileName(extension ? `${FALLBACK_NAME}.${extension}` : FALLBACK_NAME, FALLBACK_NAME),
    contentType,
    ...(typeof size === 'number' && Number.isSafeInteger(size) && size >= 0 ? { sizeBytes: size } : {}),
  };
}

/** The receipt record without Pleo's signed link (`url`): the link the answer gives is the host's. */
function withoutLink(receipt: Record<string, unknown>): Record<string, unknown> {
  const { url: _link, ...rest } = receipt;
  return rest;
}

function isSmallImage(metadata: { contentType: string; sizeBytes?: number }): boolean {
  return (
    (metadata.contentType === FILE_TYPES.jpeg || metadata.contentType === FILE_TYPES.png) &&
    metadata.sizeBytes !== undefined &&
    metadata.sizeBytes <= MAX_INLINE_IMAGE_BYTES
  );
}

/** The bytes at a link up to MAX_INLINE_IMAGE_BYTES, as an image block when they are a JPEG or PNG. */
async function imageAt(client: PleoClient, link: unknown): Promise<InlineImage | undefined> {
  const opened = await client.openFileLink(link);
  const bytes = await readStreamUpTo(opened.body, MAX_INLINE_IMAGE_BYTES);
  return bytes ? inlineImage(bytes) : undefined;
}

/**
 * A small image to show next to the link: the receipt itself when it is a small JPEG or PNG, else Pleo's thumbnail of
 * it (only when no file kind was asked for and Pleo names the receipt's type). A failure here never fails the answer.
 */
async function smallImage(
  client: PleoClient,
  ids: ReceiptIds,
  receipt: Record<string, unknown>,
  metadata: { contentType: string; sizeBytes?: number },
): Promise<InlineImage | undefined> {
  try {
    if (isSmallImage(metadata)) return await imageAt(client, receipt.url);
    if (ids.fileType !== undefined || metadata.contentType === 'application/octet-stream') return undefined;
    const thumbnail = await readReceipt(client, ids, 'THUMBNAIL');
    return isSmallImage(fileMetadata(thumbnail)) ? await imageAt(client, thumbnail.url) : undefined;
  } catch {
    return undefined;
  }
}

/** The ids of the receipt's file, for the host's link and openFile: the tool's own input values. */
function fileIds(ids: ReceiptIds): Record<string, string> {
  return {
    accountingEntryId: ids.accountingEntryId,
    receiptId: ids.receiptId,
    ...(ids.fileType ? { fileType: ids.fileType } : {}),
  };
}

/**
 * get_receipt. In the gateway: the receipt without Pleo's link, the host's link as `file`, and a small image when
 * there is one; refused before anything is sent when the host gives no file links. On the MCP server: Pleo's answer.
 */
export async function getReceipt(client: PleoClient, ids: ReceiptIds): Promise<unknown> {
  if (!inGatewayCall()) {
    return client.get(`/v1/accounting-entries/${pathParam(ids.accountingEntryId)}/receipts/${pathParam(ids.receiptId)}`, {
      file_type: ids.fileType,
    });
  }
  const links = currentFileLinks();
  if (!links) throw new Error(FILE_LINKS_UNAVAILABLE);
  const receipt = await readReceipt(client, ids);
  const metadata = fileMetadata(receipt);
  const link = await links({ ids: fileIds(ids), ...metadata });
  const file = fileReference(metadata, link);
  const image = await smallImage(client, ids, receipt, metadata);
  return withImages({ receipt: withoutLink(receipt), file }, image ? [image] : []);
}

/** A receipt file opened for the gateway's openFile: the body as it arrives, and its name, type and size. */
export interface OpenedReceipt {
  body: ReadableStream<Uint8Array>;
  fileName: string;
  contentType: string;
  sizeBytes?: number;
}

/** Open the receipt's file as a stream. The receipt is read again, so the link to the file is a fresh one. */
export async function openReceipt(client: PleoClient, ids: ReceiptIds): Promise<OpenedReceipt> {
  const receipt = await readReceipt(client, ids);
  const metadata = fileMetadata(receipt);
  const opened = await client.openFileLink(receipt.url);
  const sizeBytes = metadata.sizeBytes ?? opened.sizeBytes;
  return {
    body: opened.body,
    fileName: metadata.fileName,
    contentType: metadata.contentType === 'application/octet-stream' && opened.contentType ? opened.contentType : metadata.contentType,
    ...(sizeBytes === undefined ? {} : { sizeBytes }),
  };
}

/**
 * search_receipts in the gateway: each receipt without Pleo's signed link to its file (get_receipt gives the host's
 * link). On the MCP server, Pleo's answer as it is.
 */
export function receiptSearchAnswer(answer: unknown): unknown {
  if (!inGatewayCall() || !answer || typeof answer !== 'object' || Array.isArray(answer)) return answer;
  const data = (answer as { data?: unknown }).data;
  if (!Array.isArray(data)) return answer;
  return {
    ...(answer as Record<string, unknown>),
    data: data.map(entry => (entry && typeof entry === 'object' && !Array.isArray(entry) ? withoutLink(entry as Record<string, unknown>) : entry)),
  };
}
