const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY;
const TOKEN_SECRET = process.env.SUPABASE_SERVICE_KEY || 'fallback-secret-key';
const DATA_GO_KR_KEY = process.env.DATA_GO_KR_KEY || '';

const ENDPOINTS = {
  GENERAL: 'https://apis.data.go.kr/1741000/general_restaurants/info',
  CAFE: 'https://apis.data.go.kr/1741000/rest_restaurants/info',
  BAKERY: 'https://apis.data.go.kr/1741000/bakeries/info',
  SCREEN: 'https://apis.data.go.kr/1741000/virtual_experience_sports/info'
};

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  if (sig !== expected) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch (e) {
    return null;
  }
}

async function checkUserActive(userId, deviceId, isAdmin) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/app_users?id=eq.${userId}&select=is_approved,device_id&limit=1`, {
    headers: { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` }
  });
  const rows = await res.json();
  const u = Array.isArray(rows) ? rows[0] : null;
  if (!u || !u.is_approved) return false;
  if (!isAdmin && u.device_id !== deviceId) return false;
  return true;
}

function extractItems(data) {
  const b = data?.response?.body?.items;
  if (Array.isArray(b)) return b;
  if (b && Array.isArray(b.item)) return b.item;
  if (b && typeof b.item === 'object') return [b.item];
  if (Array.isArray(data?.body?.items)) return data.body.items;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.data)) return data.data;
  return [];
}

exports.handler = async (event) => {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
  };

  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 200, headers, body: '' };
  }

  try {
    const authHeader = event.headers.authorization || event.headers.Authorization || '';
    const token = authHeader.replace(/^Bearer\s+/i, '');
    const session = verifyToken(token);

    const body = JSON.parse(event.body || '{}');
    const clientDeviceId = String(body.deviceId || '');

    if (!session || session.exp < Date.now()) {
      return { statusCode: 401, headers, body: JSON.stringify({ error: '로그인이 만료되었습니다. 다시 로그인해 주세요.' }) };
    }

    const valid = await checkUserActive(session.id, clientDeviceId, session.isAdmin);
    if (!valid) {
      return { statusCode: 403, headers, body: JSON.stringify({ error: '승인이 해제되었거나 등록된 단말기가 아닙니다.' }) };
    }

    const { bizIds = ['GENERAL'], startNum, serverKeyword } = body;
    const keyParam = DATA_GO_KR_KEY.includes('%') ? DATA_GO_KR_KEY : encodeURIComponent(DATA_GO_KR_KEY);

    const results = {};
    const errors = {};

    await Promise.all(bizIds.map(async (bizId) => {
      const baseUrl = ENDPOINTS[bizId];
      if (!baseUrl) return;
      try {
        let collected = [];
        let pageNo = 1;
        while (pageNo <= 5) {
          const params = [
            `serviceKey=${keyParam}`,
            `pageNo=${pageNo}`,
            `numOfRows=100`,
            `returnType=json`,
            `cond[LCPMT_YMD::GTE]=${startNum}`
          ];
          if (serverKeyword) {
            params.push(`cond[ROAD_NM_ADDR::LIKE]=${encodeURIComponent(serverKeyword)}`);
          }
          const r = await fetch(`${baseUrl}?${params.join('&')}`);
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          const d = await r.json();
          const code = String(d?.response?.header?.resultCode ?? d?.header?.resultCode ?? '');
          if (code !== '' && code !== '00' && code !== '0') {
            throw new Error(d?.response?.header?.resultMsg || `오류 ${code}`);
          }
          const items = extractItems(d);
          collected = collected.concat(items);
          const total = Number(d?.response?.body?.totalCount ?? d?.body?.totalCount ?? items.length);
          if (items.length < 100 || collected.length >= total) break;
          pageNo++;
        }
        results[bizId] = collected;
      } catch (e) {
        errors[bizId] = e.message;
      }
    }));

    return {
      statusCode: 200,
      headers,
      body: JSON.stringify({ results, errors })
    };
  } catch (err) {
    return { statusCode: 500, headers, body: JSON.stringify({ error: err.message }) };
  }
};