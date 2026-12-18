// Receipts as files in the gateway (src/tools/pleo-receipts.ts, src/attachments.ts): get_receipt answers with the
// host's link and a small image, never with Pleo's link or the bytes; openFile streams the file; attach_receipt checks
// every file before anything is sent and carries the catalog's file mark.
import { Buffer } from 'node:buffer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FILE_LINKS_UNAVAILABLE, FILE_LINK_REFUSED, readStreamUpTo } from '../src/attachments.js';
import { createPleoGateway, pleoToolCatalog, STREAM_KEY_REFUSED, type FileLinkRequest, type GatewayJsonObject } from '../src/gateway.js';

const KEY = 'tenant-a-key-0123456789abcdef';
const BASE = 'https://pleo.example.test';
const FILES = 'https://files.example.test';
const ENTRY = '4b2d6c8e-1a3f-4e5d-9c7b-2f1e0d9c8b7a';
const RECEIPT = '7c9e1a2b-3d4f-4a5b-8c6d-0e1f2a3b4c5d';
const HOST_LINK = { url: 'https://host.example.test/file/abc', expiresAt: '2026-12-18T12:15:00Z' };
const PDF_BASE64 = Buffer.from('%PDF-1.4\n%test receipt\n').toString('base64');
const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv('PLEO_ENABLE_WRITES', '');
  vi.stubEnv('PLEO_AUDIT_LOG', '');
  vi.stubEnv('PLEO_POLICY_PATH', '');
});

afterEach(() => {
  vi.unstubAllEnvs();
});

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });
}

interface Seen {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

/** Pleo's API and its file storage: a receipt of the given type and size, whose file is `bytes`. */
function pleo(receipt: { mimeType: string; sizeInBytes: number }, bytes: Uint8Array, thumbnail?: Uint8Array) {
  const seen: Seen[] = [];
  const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined;
    seen.push({ url: url.toString(), method: init?.method ?? 'GET', headers: { ...((init?.headers ?? {}) as Record<string, string>) }, body });
    if (url.origin === FILES) {
      const file = url.pathname === '/thumb' ? thumbnail : bytes;
      return file ? new Response(file, { status: 200, headers: { 'content-type': 'application/octet-stream' } }) : new Response(null, { status: 404 });
    }
    if (url.pathname === `/v1/accounting-entries/${ENTRY}/receipts/${RECEIPT}`) {
      if (url.searchParams.get('file_type') === 'THUMBNAIL') {
        return jsonResponse({ data: { id: RECEIPT, mimeType: 'image/png', sizeInBytes: thumbnail?.byteLength ?? 0, url: `${FILES}/thumb?sig=x` } });
      }
      return jsonResponse({
        data: { id: RECEIPT, accountingEntryId: ENTRY, fileType: 'ORIGINAL', source: 'APP_SHARE', ...receipt, url: `${FILES}/file?sig=secret-signature` },
      });
    }
    if (url.pathname === '/v2/accounting-entries:enrich') return jsonResponse({ data: { receiptStatus: 'UPLOADED', accountingEntryId: ENTRY } });
    if (url.pathname === '/v1/accounting-entries/receipts:search') {
      return jsonResponse({ data: [{ id: RECEIPT, url: `${FILES}/file?sig=secret-signature` }], pagination: {} });
    }
    return new Response(null, { status: 404 });
  });
  return { seen, fetchImpl };
}

function gateway(fetchImpl: typeof fetch, fileLinks?: (file: FileLinkRequest) => Promise<{ url: string; expiresAt: string }>, enableWrites = false) {
  return createPleoGateway({ apiKey: KEY, baseUrl: BASE, fetchImpl, policy: { enableWrites }, ...(fileLinks ? { fileLinks } : {}) });
}

const ids = { accountingEntryId: ENTRY, receiptId: RECEIPT };

describe('get_receipt in the gateway', () => {
  it('is refused before anything is sent when the host gives no file links', async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 2000 }, new Uint8Array());
    const result = await gateway(fetchImpl).callTool('get_receipt', ids);
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toBe(FILE_LINKS_UNAVAILABLE);
    expect(seen).toEqual([]);
  });

  it("answers with the host's link and never Pleo's, with a small image of a PNG", async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'image/png', sizeInBytes: PNG.byteLength }, PNG);
    const requests: FileLinkRequest[] = [];
    const result = await gateway(fetchImpl, async file => {
      requests.push(file);
      return HOST_LINK;
    }).callTool('get_receipt', ids);
    expect(result.isError).toBeUndefined();
    expect(requests).toEqual([{ tool: 'get_receipt', ids, fileName: 'pleo-receipt.png', contentType: 'image/png', sizeBytes: PNG.byteLength }]);
    expect(result.structuredContent).toMatchObject({
      receipt: { id: RECEIPT, mimeType: 'image/png' },
      file: { fileName: 'pleo-receipt.png', contentType: 'image/png', sizeBytes: PNG.byteLength, ...HOST_LINK },
    });
    expect(JSON.stringify(result)).not.toContain('secret-signature');
    expect(result.shown).toEqual([{ type: 'image', mimeType: 'image/png', data: Buffer.from(PNG).toString('base64') }]);
    // Pleo's file link gets no credentials.
    const file = seen.find(request => new URL(request.url).origin === FILES)!;
    expect(file.headers).toEqual({});
    expect(seen.filter(request => new URL(request.url).origin === BASE)[0]!.headers.Authorization).toMatch(/^Basic /);
  });

  it("shows Pleo's thumbnail of a PDF, and nothing when there is none", async () => {
    const withThumb = pleo({ mimeType: 'application/pdf', sizeInBytes: 200_000 }, new Uint8Array(), PNG);
    const result = await gateway(withThumb.fetchImpl, async () => HOST_LINK).callTool('get_receipt', ids);
    expect(result.shown).toHaveLength(1);
    expect(result.structuredContent).toMatchObject({ file: { fileName: 'pleo-receipt.pdf', contentType: 'application/pdf' } });

    const without = pleo({ mimeType: 'application/pdf', sizeInBytes: 200_000 }, new Uint8Array());
    const plain = await gateway(without.fetchImpl, async () => HOST_LINK).callTool('get_receipt', ids);
    expect(plain.isError).toBeUndefined();
    expect(plain.shown).toBeUndefined();
  });

  it("refuses when the host's link is not usable", async () => {
    const { fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 2000 }, new Uint8Array());
    const result = await gateway(fetchImpl, async () => ({ url: 'http://host.example.test/x', expiresAt: 'soon' })).callTool('get_receipt', ids);
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain(FILE_LINK_REFUSED);
  });

  it("leaves Pleo's links out of search_receipts", async () => {
    const { fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 2000 }, new Uint8Array());
    const result = await gateway(fetchImpl).callTool('search_receipts', { companyId: ENTRY });
    expect(result.isError).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain('secret-signature');
    expect(result.structuredContent).toMatchObject({ data: [{ id: RECEIPT }] });
  });
});

describe('openFile', () => {
  it('streams the receipt from Pleo\'s file storage with its name and type', async () => {
    const bytes = Buffer.from(PDF_BASE64, 'base64');
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: bytes.byteLength }, bytes);
    const opened = await gateway(fetchImpl, async () => HOST_LINK).openFile('get_receipt', ids);
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    expect(opened).toMatchObject({ fileName: 'pleo-receipt.pdf', contentType: 'application/pdf', sizeBytes: bytes.byteLength });
    const read = await readStreamUpTo(opened.body, 1_000_000);
    expect(Buffer.from(read!).toString('base64')).toBe(PDF_BASE64);
    expect(seen.find(request => new URL(request.url).origin === FILES)!.headers).toEqual({});
  });

  it('stops a file whose bytes hold the key', async () => {
    const bytes = Buffer.from(`%PDF-1.4 ${KEY} end`);
    const { fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: bytes.byteLength }, bytes);
    const opened = await gateway(fetchImpl).openFile('get_receipt', ids);
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    await expect(readStreamUpTo(opened.body, 1_000_000)).rejects.toThrow(STREAM_KEY_REFUSED);
  });

  it('refuses a tool that shows no file, ids that do not fit, and a disabled tool', async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 10 }, new Uint8Array());
    const other = await gateway(fetchImpl).openFile('get_vendor', { vendorId: ENTRY });
    expect(other.ok).toBe(false);
    const bad = await gateway(fetchImpl).openFile('get_receipt', { accountingEntryId: 'not a uuid' });
    expect(bad.ok).toBe(false);
    const disabled = await createPleoGateway({ apiKey: KEY, baseUrl: BASE, fetchImpl, policy: { disabledTools: ['get_receipt'] } }).openFile('get_receipt', ids);
    expect(disabled.ok).toBe(false);
    expect(seen).toEqual([]);
  });

  it("refuses Pleo's link when it is not https", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      jsonResponse({ data: { id: RECEIPT, mimeType: 'application/pdf', sizeInBytes: 10, url: 'http://files.example.test/file' } }),
    );
    const opened = await gateway(fetchImpl).openFile('get_receipt', ids);
    expect(opened.ok).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});

describe('openFile: what comes back from the file storage', () => {
  /** Pleo's API with a receipt of `mimeType`, and the file storage answering with `file`. */
  function storage(mimeType: string, file: () => Response, link = `${FILES}/file?sig=x`) {
    return vi.fn<typeof fetch>(async input => {
      const url = new URL(String(input));
      if (url.origin === BASE) return jsonResponse({ data: { id: RECEIPT, mimeType, sizeInBytes: 9, url: link } });
      return file();
    });
  }

  it('cleans the type of the file: no parameters, lower case, and only a plain type/subtype', async () => {
    const pdf = Buffer.from('%PDF-1.4\n');
    const withParameter = storage('UNKNOWN', () => new Response(pdf, { headers: { 'content-type': 'Application/PDF; charset=binary' } }));
    const opened = await gateway(withParameter).openFile('get_receipt', ids);
    expect(opened).toMatchObject({ ok: true, fileName: 'pleo-receipt', contentType: 'application/pdf' });

    const odd = storage('UNKNOWN', () => new Response(pdf, { headers: { 'content-type': 'not a type' } }));
    expect(await gateway(odd).openFile('get_receipt', ids)).toMatchObject({ ok: true, contentType: 'application/octet-stream' });

    const fromPleo = storage('IMAGE/PNG; q=1', () => new Response(PNG, { headers: { 'content-type': 'text/plain' } }));
    expect(await gateway(fromPleo).openFile('get_receipt', ids)).toMatchObject({ ok: true, fileName: 'pleo-receipt.png', contentType: 'image/png' });
  });

  it('refuses a redirect from the file storage, and does not follow it', async () => {
    for (const status of [301, 302, 307, 308]) {
      const fetchImpl = storage('application/pdf', () => new Response(null, { status, headers: { location: 'https://elsewhere.example.test/x' } }));
      const opened = await gateway(fetchImpl).openFile('get_receipt', ids);
      expect(opened.ok, String(status)).toBe(false);
      expect(fetchImpl).toHaveBeenCalledTimes(2);
      expect(fetchImpl.mock.calls.every(([input]) => new URL(String(input)).hostname !== 'elsewhere.example.test')).toBe(true);
      expect(fetchImpl.mock.calls[1]![1]?.redirect).toBe('manual');
    }
  });

  it('opens a loopback http link only when the API itself is on loopback', async () => {
    const pdf = () => new Response(Buffer.from('%PDF-1.4\n'));
    const remote = storage('application/pdf', pdf, 'http://127.0.0.1:9/file');
    expect((await gateway(remote).openFile('get_receipt', ids)).ok).toBe(false);
    expect(remote).toHaveBeenCalledTimes(1);

    const local = vi.fn<typeof fetch>(async input =>
      new URL(String(input)).pathname.startsWith('/v1/')
        ? jsonResponse({ data: { id: RECEIPT, mimeType: 'application/pdf', sizeInBytes: 9, url: 'http://127.0.0.1:9/file' } })
        : pdf(),
    );
    const opened = await createPleoGateway({ apiKey: KEY, baseUrl: 'http://127.0.0.1:8', fetchImpl: local }).openFile('get_receipt', ids);
    expect(opened.ok).toBe(true);
  });
});

describe('attach_receipt', () => {
  const purchase = { amount: 12500, currency: 'DKK', cardLastFourDigits: '1234', merchantName: 'Kontorforsyning', settledAt: '2026-11-20T10:00:00Z' };

  it('carries the file mark in the catalog', () => {
    expect(pleoToolCatalog.find(entry => entry.name === 'attach_receipt')!.file).toEqual({
      field: 'contentBase64',
      nameField: 'fileName',
      typeField: 'contentType',
      maxBytes: 10 * 1024 * 1024,
      types: ['pdf', 'png', 'jpeg', 'heic'],
    });
    expect(pleoToolCatalog.filter(entry => entry.file).map(entry => entry.name)).toEqual(['attach_receipt']);
  });

  it('sends a file given as contentBase64 to Pleo as base64', async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 10 }, new Uint8Array());
    const result = await gateway(fetchImpl, undefined, true).callTool('attach_receipt', {
      ...purchase,
      fileName: 'kvittering.pdf',
      contentBase64: PDF_BASE64,
      contentType: 'application/pdf',
    });
    expect(result.isError).toBeUndefined();
    expect(seen[0]!.body).toEqual({ receipts: [PDF_BASE64] });
    expect(result.structuredContent).toMatchObject({ done: 'receipt attached to the purchase', receiptStatus: 'UPLOADED' });
  });

  it('refuses a file of another type, a type that does not match, and bad base64, before anything is sent', async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 10 }, new Uint8Array());
    const gw = gateway(fetchImpl, undefined, true);
    const files: GatewayJsonObject[] = [
      { contentBase64: Buffer.from('just some text here').toString('base64') },
      { contentBase64: PDF_BASE64, contentType: 'image/png' },
      { contentBase64: `${PDF_BASE64.slice(0, -4)} abc` },
      { receipts: [Buffer.from('GIF89a and more bytes').toString('base64')] },
      {},
    ];
    for (const file of files) {
      const result = await gw.callTool('attach_receipt', { ...purchase, ...file });
      expect(result.isError, JSON.stringify(file)).toBe(true);
      expect(result.content[0]!.text).not.toContain(PDF_BASE64);
    }
    expect(seen).toEqual([]);
  });

  it('checks every row of attach_receipts before any row is sent', async () => {
    const { seen, fetchImpl } = pleo({ mimeType: 'application/pdf', sizeInBytes: 10 }, new Uint8Array());
    const result = await gateway(fetchImpl, undefined, true).callTool('attach_receipts', {
      items: [
        { ...purchase, contentBase64: PDF_BASE64 },
        { ...purchase, merchantName: 'Kiosk', contentBase64: Buffer.from('not a receipt').toString('base64') },
      ],
    });
    expect(result.isError).toBe(true);
    expect(seen).toEqual([]);
  });
});
