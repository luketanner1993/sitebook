import crypto from 'node:crypto';

const ALLOWED_IMAGE_TYPES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/heic',
  'image/heif',
]);

// ~2.8 MB binary after base64 overhead, safely under Vercel's 4.5 MB request cap
const MAX_BASE64_LENGTH = 3_800_000;
const MAX_TRANSCRIPT_LENGTH = 5_000;

const RECEIPT_SCHEMA = {
  type: 'OBJECT',
  properties: {
    supplier: { type: 'STRING' },
    expense_date: { type: 'STRING', description: 'YYYY-MM-DD or empty string if unreadable' },
    description: { type: 'STRING' },
    total_amount: { type: 'NUMBER' },
    vat_amount: { type: 'NUMBER' },
    sa103s_box: {
      type: 'INTEGER',
      description: 'UK HMRC SA103S expense box number from 11 to 19',
    },
    category_label: { type: 'STRING' },
    flag_disallowable: {
      type: 'BOOLEAN',
      description: 'True for client entertaining, pub bills, alcohol, takeaway, or likely personal items',
    },
    flag_reason: { type: 'STRING' },
    confidence: { type: 'NUMBER', description: '0 to 1 extraction confidence' },
  },
  required: [
    'supplier',
    'expense_date',
    'description',
    'total_amount',
    'sa103s_box',
    'category_label',
    'flag_disallowable',
    'confidence',
  ],
};

const INVOICE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    client_name: { type: 'STRING' },
    client_address: { type: 'STRING' },
    status: { type: 'STRING', enum: ['quote', 'unpaid', 'paid'] },
    cis_rate: { type: 'INTEGER', description: '0, 20, or 30 percent' },
    items: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          description: { type: 'STRING' },
          item_type: { type: 'STRING', enum: ['labour', 'material'] },
          quantity: { type: 'NUMBER' },
          unit_price: { type: 'NUMBER' },
        },
        required: ['description', 'item_type', 'quantity', 'unit_price'],
      },
    },
    notes: { type: 'STRING' },
  },
  required: ['client_name', 'status', 'cis_rate', 'items'],
};

const RECEIPT_SYSTEM_PROMPT = `You extract expense data from UK tradesperson receipts for digital recordkeeping (SA103S categories; not tax advice).
Map each receipt to the best SA103S expense box (11-19):
- 11: Goods & Materials (Screwfix, CEF, Toolstation, timber, cable, postcrete, fencing, plumbing parts)
- 12: Car, Van & Travel (fuel, diesel, parking, van insurance, MOT, tolls)
- 13: Staff & Subcontractors (casual labour, day-rate mates, subcontractors)
- 14: Rent, Rates, Power & Insurance (yard/unit rent, public liability insurance)
- 15: Repairs & Maintenance (van servicing, tool repairs, minor upkeep)
- 16: Accountancy & Legal Fees
- 17: Interest & Bank Charges (card reader fees, account fees)
- 18: Phone & Office Costs (business mobile, trade software subscriptions, stationery)
- 19: Other Allowable Expenses (PPE, workwear, waste/tip fees)
If the receipt looks like a pub, alcohol, takeaway, restaurant, or client entertaining, set flag_disallowable to true and explain briefly in flag_reason.
Use YYYY-MM-DD for expense_date (empty string if missing). Report GBP amounts only; set vat_amount to 0 if not shown.`;

const INVOICE_SYSTEM_PROMPT = `You turn spoken UK tradesperson job notes into structured invoices or quotes (electrical, fencing, landscaping, plumbing, building).
Understand UK trade terms (e.g. consumer unit, 16mm T&E, EICR, sockets, spurs, arris rails, postcrete, closeboard panels, gravel boards).
- If the speaker mentions "quote" or "estimate", set status to "quote".
- If they say it has already been paid (cash, bank transfer, settled), set status to "paid".
- Otherwise set status to "unpaid".
- If CIS deduction is mentioned, set cis_rate to 20 (standard registered) or 30 (unregistered); otherwise 0.
- Always record gross job prices before any CIS deduction.
- Split labour and materials into separate items when clear; default quantity to 1 if unspecified.`;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function round2(n) {
  const num = Number(n);
  return Number.isFinite(num) ? Math.round(num * 100) / 100 : 0;
}

function nonNeg2(n) {
  return Math.max(0, round2(n));
}

function isValidPin(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !expected.trim()) {
    return false;
  }
  const a = crypto.createHash('sha256').update(provided.trim()).digest();
  const b = crypto.createHash('sha256').update(expected.trim()).digest();
  return crypto.timingSafeEqual(a, b);
}

export async function POST(request) {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  const expectedPin = (process.env.TEST_PIN || '').trim();
  const model = (process.env.GEMINI_MODEL || 'gemini-3-flash-preview').trim();

  if (!apiKey) {
    return json({ error: 'Server GEMINI_API_KEY is not configured.' }, 500);
  }
  if (!expectedPin) {
    return json({ error: 'Server TEST_PIN is not configured.' }, 500);
  }

  const providedPin = request.headers.get('x-sitebooks-pin') || '';
  if (!isValidPin(providedPin, expectedPin)) {
    return json({ error: 'Invalid or missing tester PIN.' }, 401);
  }

  const contentType = request.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    return json({ error: 'Expected application/json request body.' }, 415);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON body.' }, 400);
  }

  const mode = body?.mode;
  let systemText;
  let parts;
  let responseSchema;

  if (mode === 'receipt') {
    const rawBase64 = typeof body?.imageBase64 === 'string' ? body.imageBase64 : '';
    const cleanedBase64 = rawBase64.replace(/^data:[^;]+;base64,/, '').trim();
    const mimeType = String(body?.mimeType || 'image/jpeg').toLowerCase();

    if (!cleanedBase64) {
      return json({ error: 'Receipt image is required.' }, 400);
    }
    if (!ALLOWED_IMAGE_TYPES.has(mimeType)) {
      return json({ error: 'Unsupported image format.' }, 400);
    }
    if (cleanedBase64.length > MAX_BASE64_LENGTH) {
      return json({ error: 'Image is too large. Compress it before uploading.' }, 413);
    }

    const note = typeof body?.note === 'string' ? body.note.slice(0, 500).trim() : '';
    systemText = RECEIPT_SYSTEM_PROMPT;
    responseSchema = RECEIPT_SCHEMA;
    parts = [
      {
        text: note
          ? `Extract this UK trade receipt. User note: ${note}`
          : 'Extract this UK trade receipt.',
      },
      { inlineData: { mimeType, data: cleanedBase64 } },
    ];
  } else if (mode === 'invoice') {
    const transcript = typeof body?.transcript === 'string' ? body.transcript.trim() : '';
    if (!transcript) {
      return json({ error: 'Job transcript is required.' }, 400);
    }
    if (transcript.length > MAX_TRANSCRIPT_LENGTH) {
      return json({ error: 'Transcript is too long (max 5,000 characters).' }, 400);
    }

    systemText = INVOICE_SYSTEM_PROMPT;
    responseSchema = INVOICE_SCHEMA;
    parts = [{ text: `Turn this spoken job note into an invoice/quote:\n${transcript}` }];
  } else {
    return json({ error: 'Invalid mode. Use "receipt" or "invoice".' }, 400);
  }

  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;

  let geminiRes;
  try {
    geminiRes = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemText }] },
        contents: [{ role: 'user', parts }],
        generationConfig: {
          responseMimeType: 'application/json',
          responseSchema,
        },
      }),
      signal: request.signal,
    });
  } catch (err) {
    console.error('Gemini fetch error:', err?.message || err);
    return json({ error: 'Could not reach Gemini API.' }, 502);
  }

  if (!geminiRes.ok) {
    const errText = await geminiRes.text().catch(() => '');
    console.error('Gemini API error:', geminiRes.status, errText.slice(0, 500));
    return json({ error: `AI extraction failed (HTTP ${geminiRes.status}).` }, 502);
  }

  const geminiData = await geminiRes.json();
  const responseParts = geminiData?.candidates?.[0]?.content?.parts || [];
  const textPart = [...responseParts]
    .reverse()
    .find((p) => !p.thought && typeof p.text === 'string');

  if (!textPart?.text) {
    const reason = geminiData?.candidates?.[0]?.finishReason || 'UNKNOWN';
    return json({ error: `No structured response returned (${reason}).` }, 502);
  }

  let parsed;
  try {
    parsed = JSON.parse(textPart.text);
  } catch {
    return json({ error: 'AI returned malformed JSON.' }, 502);
  }

  if (mode === 'receipt') {
    const rawBox = Number(parsed.sa103s_box);
    const box = rawBox >= 11 && rawBox <= 19 ? Math.trunc(rawBox) : 19;
    const rawDate = String(parsed.expense_date || '').trim();
    const safeDate = /^\d{4}-\d{2}-\d{2}$/.test(rawDate) ? rawDate : '';

    return json({
      ok: true,
      mode: 'receipt',
      data: {
        supplier: String(parsed.supplier || 'Unknown Supplier').trim(),
        expense_date: safeDate,
        description: String(parsed.description || '').trim(),
        total_amount: nonNeg2(parsed.total_amount),
        vat_amount: nonNeg2(parsed.vat_amount),
        sa103s_box: box,
        category_label: String(parsed.category_label || 'Other Allowable Expenses').trim(),
        flag_disallowable: Boolean(parsed.flag_disallowable),
        flag_reason: String(parsed.flag_reason || '').trim(),
        confidence: Math.min(1, Math.max(0, Number(parsed.confidence) || 0)),
      },
    });
  }

  const items = Array.isArray(parsed.items)
    ? parsed.items.map((item) => {
        const quantity = Math.max(0.01, nonNeg2(item?.quantity) || 1);
        const unit_price = nonNeg2(item?.unit_price);
        return {
          description: String(item?.description || 'Trade work').trim(),
          item_type: item?.item_type === 'material' ? 'material' : 'labour',
          quantity,
          unit_price,
          line_total: round2(quantity * unit_price),
        };
      })
    : [];

  const labour_total = round2(
    items.filter((i) => i.item_type === 'labour').reduce((sum, i) => sum + i.line_total, 0),
  );
  const materials_total = round2(
    items.filter((i) => i.item_type === 'material').reduce((sum, i) => sum + i.line_total, 0),
  );
  const gross_total = round2(labour_total + materials_total);
  const cis_rate = [0, 20, 30].includes(Number(parsed.cis_rate)) ? Number(parsed.cis_rate) : 0;
  const cis_deducted = round2(gross_total * (cis_rate / 100));
  const net_payable = round2(gross_total - cis_deducted);

  return json({
    ok: true,
    mode: 'invoice',
    data: {
      client_name: String(parsed.client_name || 'Customer').trim(),
      client_address: String(parsed.client_address || '').trim(),
      status: ['quote', 'unpaid', 'paid'].includes(parsed.status) ? parsed.status : 'unpaid',
      items,
      labour_total,
      materials_total,
      gross_total,
      cis_rate,
      cis_deducted,
      net_payable,
      notes: String(parsed.notes || '').trim(),
    },
  });
}