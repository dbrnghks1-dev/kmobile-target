const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY;
const TOKEN_SECRET = process.env.SUPABASE_SERVICE_KEY || 'fallback-secret-key';

function hashPassword(pw) {
  return crypto.createHash('sha256').update(String(pw)).digest('hex');
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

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

async function sbFetch(path, options = {}) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...options,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      Prefer: 'return=representation',
      ...(options.headers || {})
    }
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch (e) {}
  return { ok: res.ok, status: res.status, data: json };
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
    const body = JSON.parse(event.body || '{}');
    const { action } = body;

    if (action === 'register') {
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '').trim();
      const userMemo = String(body.userMemo || '').trim();
      const deviceId = String(body.deviceId || '').trim();
      const deviceInfo = String(body.deviceInfo || '').trim();

      if (username.length < 3 || password.length < 4) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: '아이디는 3자 이상, 비밀번호는 4자 이상 입력해 주세요.' }) };
      }
      if (!deviceId) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: '단말기 식별 정보를 확인할 수 없습니다.' }) };
      }

      const countRes = await sbFetch('app_users?select=id&limit=1');
      const isFirstUser = Array.isArray(countRes.data) && countRes.data.length === 0;

      const insertRes = await sbFetch('app_users', {
        method: 'POST',
        body: JSON.stringify({
          username,
          password_hash: hashPassword(password),
          user_memo: userMemo,
          device_id: deviceId,
          device_info: deviceInfo,
          is_approved: isFirstUser,
          is_admin: isFirstUser
        })
      });

      if (!insertRes.ok) {
        const msg = insertRes.data?.message || '';
        if (msg.includes('duplicate') || insertRes.status === 409) {
          return { statusCode: 409, headers, body: JSON.stringify({ error: '이미 사용 중인 아이디입니다.' }) };
        }
        return { statusCode: 500, headers, body: JSON.stringify({ error: '회원가입 처리 중 오류가 발생했습니다.' }) };
      }

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({
          ok: true,
          isFirstUser,
          message: isFirstUser
            ? '최초 관리자 계정으로 등록 및 자동 승인되었습니다. 바로 로그인해 주세요!'
            : '가입 신청 및 현재 단말기 등록이 완료되었습니다. 관리자 승인 후 이용 가능합니다.'
        })
      };
    }

    if (action === 'login') {
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '').trim();
      const deviceId = String(body.deviceId || '').trim();

      const res = await sbFetch(`app_users?username=eq.${encodeURIComponent(username)}&limit=1`);
      const user = Array.isArray(res.data) ? res.data[0] : null;

      if (!user || user.password_hash !== hashPassword(password)) {
        return { statusCode: 401, headers, body: JSON.stringify({ error: '아이디 또는 비밀번호가 일치하지 않습니다.' }) };
      }

      if (!user.device_id) {
        await sbFetch(`app_users?id=eq.${user.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ device_id: deviceId, device_info: body.deviceInfo || '' })
        });
        user.device_id = deviceId;
      }

      if (!user.is_admin && user.device_id !== deviceId) {
        return {
          statusCode: 403,
          headers,
          body: JSON.stringify({
            error: '등록되지 않은 단말기입니다. 계정 공유 방지를 위해 최초 등록·승인된 기기 1대에서만 사용할 수 있습니다. (기기 변경 시 관리자 문의)'
          })
        };
      }

      if (!user.is_approved) {
        return {
          statusCode: 403,
          headers,
          body: JSON.stringify({
            error: '현재 관리자 승인 대기 중입니다. 승인 완료 후 접속해 주세요.'
          })
        };
      }

      const token = signToken({
        id: user.id,
        username: user.username,
        deviceId: user.device_id,
        isAdmin: user.is_admin,
        exp: Date.now() + 7 * 24 * 60 * 60 * 1000
      });

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({
          ok: true,
          token,
          user: {
            username: user.username,
            isAdmin: user.is_admin
          },
          naverClientId: process.env.NAVER_MAP_CLIENT_ID || ''
        })
      };
    }

    const authHeader = event.headers.authorization || event.headers.Authorization || '';
    const token = authHeader.replace(/^Bearer\s+/i, '');
    const session = verifyToken(token);

    if (!session || !session.isAdmin || session.exp < Date.now()) {
      return { statusCode: 403, headers, body: JSON.stringify({ error: '관리자 권한이 없습니다.' }) };
    }

    if (action === 'admin_list') {
      const res = await sbFetch('app_users?select=id,username,user_memo,device_id,device_info,is_approved,is_admin,created_at&order=created_at.desc');
      return { statusCode: 200, headers, body: JSON.stringify({ users: res.data || [] }) };
    }

    if (action === 'admin_toggle_approve') {
      await sbFetch(`app_users?id=eq.${body.userId}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_approved: Boolean(body.approve) })
      });
      return { statusCode: 200, headers, body: JSON.stringify({ ok: true }) };
    }

    if (action === 'admin_reset_device') {
      await sbFetch(`app_users?id=eq.${body.userId}`, {
        method: 'PATCH',
        body: JSON.stringify({ device_id: '', device_info: '기기 초기화됨 (다음 로그인 기기 자동 등록)' })
      });
      return { statusCode: 200, headers, body: JSON.stringify({ ok: true }) };
    }

    if (action === 'admin_delete_user') {
      await sbFetch(`app_users?id=eq.${body.userId}`, { method: 'DELETE' });
      return { statusCode: 200, headers, body: JSON.stringify({ ok: true }) };
    }

    return { statusCode: 400, headers, body: JSON.stringify({ error: '잘못된 요청입니다.' }) };
  } catch (err) {
    return { statusCode: 500, headers, body: JSON.stringify({ error: err.message }) };
  }
};