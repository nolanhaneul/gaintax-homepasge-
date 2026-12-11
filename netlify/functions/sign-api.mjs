// 가인세무회계 서명 페이지 서버 기능 (Netlify Functions)
// 주소: /.netlify/functions/sign-api
//
// 필요한 Netlify 환경 변수 2개 (저장소에는 절대 넣지 마세요)
//   OFFICE_PASSWORD : 링크 만들기 화면 비밀번호
//   SIGN_SECRET     : 링크 도장(서명)용 비밀키 (무작위 긴 문자열)
//
// 하는 일
//   login  : 비밀번호 확인 → 브라우저를 닫으면 사라지는 쿠키 발급
//   status : 지금 로그인 상태인지 확인
//   logout : 로그아웃
//   stamp  : (로그인한 사무소만) 링크 내용의 해시값에 도장(HMAC)과 유효기간을 찍어 줌
//   verify : (의뢰인 화면) 링크의 도장과 유효기간 확인
//
// 의뢰인이 입력한 값이나 링크 원문은 이 서버로 오지 않아요. 64자리 해시값만 받아요.

import { createHmac, createHash, timingSafeEqual } from "node:crypto";

const COOKIE = "gain_office";
const SESSION_HOURS = 12;        // 브라우저를 계속 열어 둬도 12시간이 지나면 다시 물어봄
const DEFAULT_DAYS = 14;         // 링크 유효기간 기본값
const MAX_DAYS = 60;

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

const b64url = (buf) => Buffer.from(buf).toString("base64url");
const hmac = (key, text) => createHmac("sha256", key).update(text).digest();
const sameBytes = (a, b) => a.length === b.length && timingSafeEqual(a, b);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function readCookie(req, name) {
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}

// 비밀번호가 바뀌면 기존 로그인도 모두 풀리도록 비밀번호의 지문을 함께 섞어요.
function sessionSig(secret, password, exp) {
  const pwPrint = createHash("sha256").update(password).digest("hex");
  return b64url(hmac(secret, `session|${pwPrint}|${exp}`));
}

function sessionValid(req, secret, password) {
  const v = readCookie(req, COOKIE);
  const [expStr, sig] = v.split(".");
  const exp = Number(expStr);
  if (!exp || !sig || exp < Date.now()) return false;
  return sameBytes(Buffer.from(sig), Buffer.from(sessionSig(secret, password, exp)));
}

const linkSig = (secret, hash, exp) => b64url(hmac(secret, `link|${hash}|${exp}`));
const isHash = (h) => typeof h === "string" && /^[0-9a-f]{64}$/.test(h);

export default async (req) => {
  if (req.method !== "POST") return json(405, { ok: false, error: "POST만 받아요" });

  const PASSWORD = process.env.OFFICE_PASSWORD || "";
  const SECRET = process.env.SIGN_SECRET || "";
  if (PASSWORD.length < 8 || SECRET.length < 32) {
    return json(500, { ok: false, error: "서버 설정(환경 변수)이 아직 끝나지 않았어요" });
  }

  let body;
  try { body = await req.json(); } catch { return json(400, { ok: false, error: "요청 형식이 맞지 않아요" }); }
  const action = body && body.action;
  const secure = new URL(req.url).protocol === "https:" ? "; Secure" : "";
  const cookieBase = `Path=/.netlify/functions/; HttpOnly; SameSite=Strict${secure}`;

  switch (action) {
    case "login": {
      const given = String(body.password || "");
      // 길이 차이도 드러나지 않게 해시끼리 비교
      const a = createHash("sha256").update(given).digest();
      const b = createHash("sha256").update(PASSWORD).digest();
      if (!sameBytes(a, b)) {
        await sleep(1000); // 마구 대입하기 어렵게 1초 늦춤
        return json(401, { ok: false, error: "비밀번호가 맞지 않아요" });
      }
      const exp = Date.now() + SESSION_HOURS * 3600 * 1000;
      // Max-Age/Expires 를 넣지 않음 → 브라우저를 닫으면 쿠키가 사라짐
      return json(200, { ok: true }, { "set-cookie": `${COOKIE}=${exp}.${sessionSig(SECRET, PASSWORD, exp)}; ${cookieBase}` });
    }

    case "status":
      return json(200, { ok: sessionValid(req, SECRET, PASSWORD) });

    case "logout":
      return json(200, { ok: true }, { "set-cookie": `${COOKIE}=; ${cookieBase}; Max-Age=0` });

    case "stamp": {
      if (!sessionValid(req, SECRET, PASSWORD)) return json(401, { ok: false, error: "다시 로그인해 주세요" });
      if (!isHash(body.hash)) return json(400, { ok: false, error: "해시값 형식이 맞지 않아요" });
      let days = Number(body.days || DEFAULT_DAYS);
      if (!Number.isFinite(days) || days < 1) days = DEFAULT_DAYS;
      days = Math.min(Math.floor(days), MAX_DAYS);
      const exp = Date.now() + days * 86400 * 1000;
      return json(200, { ok: true, exp, sig: linkSig(SECRET, body.hash, exp) });
    }

    case "verify": {
      const { hash, sig } = body;
      const exp = Number(body.exp);
      if (!isHash(hash) || !exp || typeof sig !== "string") return json(200, { ok: true, valid: false, reason: "bad" });
      const good = sameBytes(Buffer.from(sig), Buffer.from(linkSig(SECRET, hash, exp)));
      if (!good) return json(200, { ok: true, valid: false, reason: "bad" });
      if (exp < Date.now()) return json(200, { ok: true, valid: false, reason: "expired", exp });
      return json(200, { ok: true, valid: true, exp });
    }

    default:
      return json(400, { ok: false, error: "알 수 없는 요청이에요" });
  }
};
