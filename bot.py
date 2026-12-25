#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Instagram -> Telegram aktarim botu.

Kullanim:
    python bot.py sync      # yeni/duzenlenen/silinen gonderileri esitler
    python bot.py refresh   # Instagram erisim anahtarini yeniler

Gunlukler (log) bilincli olarak anonimdir: hesap, kanal, gonderi kimligi
veya aciklama metni yazdirilmaz. Tum kalici veri state.enc icinde
Fernet ile sifreli tutulur; aciklamalarin yalnizca SHA-256 ozeti saklanir.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack

import requests
from cryptography.fernet import Fernet, InvalidToken

IG_API = "https://graph.instagram.com"          # Instagram Login token'lari (IGAA...)
FB_API = "https://graph.facebook.com/v23.0"     # Unified/Facebook Login token'lari (EAA...)
STATE_FILE = os.environ.get("STATE_FILE", "state.enc")
TRACK = 25                      # duzenleme/silme icin izlenen son gonderi sayisi
CAPTION_LIMIT = 1024            # Telegram medya aciklama siniri
TEXT_LIMIT = 4096               # Telegram mesaj siniri
VIDEO_MAX = 49 * 1024 * 1024    # bu boyutun ustu sikistirilir
VIDEO_TARGET = 44 * 1024 * 1024 # sikistirma hedefi
THUMB_MAX = 200 * 1024          # Telegram kapak siniri
MISS_CONFIRM = 2                # silme icin ardisik dogrulama sayisi
MAX_FAIL = 3                    # bir gonderi icin en fazla deneme
MEDIA_TRIES = 4                 # medya gelmezse baglantiya gecmeden once deneme sayisi
LINK_TRIES = 7                  # baglanti onizlemesi hazir degilse toplam deneme sayisi
FFMPEG_TIMEOUT = 120            # ffmpeg kurulumu icin en fazla sure (sn)
REFRESH_AFTER = 45 * 86400      # aylik is kacarsa sync token'i kendisi yeniler
FIELDS = "id,caption,media_type,media_url,thumbnail_url,permalink,timestamp"
CHILD_FIELDS = "id,media_type,media_url,thumbnail_url"
SUPPORTED = {"IMAGE", "VIDEO", "CAROUSEL_ALBUM"}

BOT_TOKEN = ""
CHAT_ID = ""


# --------------------------------------------------------------------------- #
# Yardimcilar
# --------------------------------------------------------------------------- #
def log(msg):
    print(msg, flush=True)


def mask(value):
    """GitHub Actions gunlugunde degeri gizler."""
    if value and os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{value}", flush=True)


def clean(text):
    """Hata metinlerinden kimlik olabilecek uzun sayilari temizler."""
    return re.sub(r"\d{5,}", "#", str(text or ""))[:200]


def sha(text):
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class ApiError(Exception):
    def __init__(self, where, status=None, code=None, desc="", subcode=None):
        self.where, self.status, self.code, self.subcode = where, status, code, subcode
        self.desc = clean(desc)
        super().__init__(f"{where}: http={status} kod={code} alt={subcode} {self.desc}".strip())


class NotReady(Exception):
    """Gonderi henuz aktarilmaya hazir degil; sonraki calismada denenir."""


class PostGone(Exception):
    """Gonderi Instagram'da artik yok."""


# --------------------------------------------------------------------------- #
# Sifreli durum dosyasi
# --------------------------------------------------------------------------- #
def load_state(fernet):
    if not os.path.exists(STATE_FILE):
        return None
    try:
        with open(STATE_FILE, "rb") as fh:
            return json.loads(fernet.decrypt(fh.read()).decode("utf-8"))
    except (InvalidToken, ValueError):
        sys.exit("Hata: state.enc cozulemedi. STATE_KEY degismis olabilir; "
                 "dosyayi silmeden once anahtari kontrol edin.")


def save_state(fernet, state):
    data = fernet.encrypt(canon(state).encode("utf-8"))
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, STATE_FILE)


# --------------------------------------------------------------------------- #
# Instagram API
# --------------------------------------------------------------------------- #
def is_fb_token(token):
    """EAA... ile baslayan token'lar graph.facebook.com uzerinden calisir
    (sistem kullanicisi token'i; suresi dolmaz, yenileme gerekmez)."""
    return token.startswith("EAA")


def media_list_path(token):
    if is_fb_token(token):
        uid = os.environ.get("IG_USER_ID", "").strip()
        if not uid:
            sys.exit("Hata: EAA token'i icin IG_USER_ID secret'i gerekli.")
        mask(uid)
        return f"{uid}/media"
    return "me/media"


def ig_get(path, token, **params):
    params["access_token"] = token
    base = FB_API if is_fb_token(token) else IG_API
    last = None
    for _ in range(3):
        try:
            r = requests.get(f"{base}/{path}", params=params, timeout=60)
        except requests.RequestException as e:
            last = ApiError("instagram", desc=type(e).__name__)
            time.sleep(5)
            continue
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200 and "error" not in body:
            return body
        err = body.get("error") or {}
        last = ApiError("instagram", r.status_code, err.get("code"),
                        err.get("message", ""), err.get("error_subcode"))
        if r.status_code >= 500 or err.get("is_transient"):
            time.sleep(5)
            continue
        raise last
    raise last


def refresh_token(state, token):
    if is_fb_token(token):
        state["token_at"] = int(time.time())
        log("Sistem kullanicisi token'i suresizdir; yenileme gerekmiyor.")
        return token
    res =ig_get("refresh_access_token", token, grant_type="ig_refresh_token")
    new = res.get("access_token")
    if not new:
        raise ApiError("instagram", desc="yeni token alinamadi")
    mask(new)
    state["ig_token"] = new
    state["token_at"] = int(time.time())
    log(f"Instagram token yenilendi (gecerlilik ~{int(res.get('expires_in', 0)) // 86400} gun).")
    return new


def get_token(state):
    """Secret'taki token degismisse onu kullanir, yoksa sifreli durumdaki
    (aylik yenilenen) token'i kullanir."""
    env_tok = os.environ.get("IG_ACCESS_TOKEN", "").strip()
    mask(env_tok)
    if env_tok:
        env_h = sha(env_tok)[:16]
        if state.get("env_token_hash") != env_h:
            state["env_token_hash"] = env_h
            state["ig_token"] = env_tok
            state["token_at"] = int(time.time())
    tok = state.get("ig_token") or env_tok
    if not tok:
        sys.exit("Hata: IG_ACCESS_TOKEN tanimli degil.")
    mask(tok)
    return tok


# --------------------------------------------------------------------------- #
# Telegram Bot API
# --------------------------------------------------------------------------- #
SEND_METHODS = {"sendMessage", "sendPhoto", "sendVideo", "sendMediaGroup"}
STALE_AFTER = 20 * 3600     # Telegram bekleyen guncellemeleri ~24 saat tutar
SEEN_REWRITE = 6 * 3600     # takip zaman damgasini en fazla 6 saatte bir yaz
_STATE = None               # kanal son-mesaj takibi icin (sync sirasinda dolu)
_POLL_OK = False


KNOWN_MAX = 300             # takip edilen son kanal mesaji kimligi sayisi


def _set_known(state, known):
    state["tg_known"] = known
    state["tg_last_id"] = known[-1] if known else None


def note_channel_msg(msg_id):
    """Kanalda var oldugu bilinen bir mesaji kaydeder."""
    if _STATE is None or not msg_id:
        return
    known = list(_STATE.get("tg_known") or [])
    if msg_id not in known:
        known.append(msg_id)
        known.sort()
        known = known[-KNOWN_MAX:]
    _set_known(_STATE, known)


def forget_channel_msgs(ids):
    """Botun kendi sildigi mesajlari takipten dusurur; boylece kanaldaki
    son mesaj yeniden hesaplanir. (Baskalarinin sildigi mesajlari Telegram
    bildirmedigi icin bunlar bilinemez.)"""
    if _STATE is None or not ids:
        return
    gone = set(ids)
    _set_known(_STATE, [i for i in (_STATE.get("tg_known") or []) if i not in gone])


def poll_channel(state):
    """Diger yoneticilerin kanala attigi mesajlari getUpdates ile ogrenir.
    Bot kendi mesajlarini guncelleme olarak almaz; onlari tg() kaydeder."""
    global _POLL_OK
    now = int(time.time())
    seen = state.get("tg_seen_at", 0)
    if "tg_known" not in state and state.get("tg_last_id"):
        state["tg_known"] = [state["tg_last_id"]]  # eski durum dosyasindan gecis
    if seen and now - seen > STALE_AFTER and state.get("tg_known"):
        _set_known(state, [])
        log("Uyari: kanal takibi uzun sure durdu; yeni bir gonderiye kadar devam mesaji eklenmeyecek.")
    bot_id = BOT_TOKEN.split(":", 1)[0]
    if state.get("tg_bot") != bot_id:
        # Bot degistiyse eski botun guncelleme sirasi gecersizdir.
        state.pop("tg_offset", None)
        state["tg_bot"] = bot_id
    offset = state.get("tg_offset")
    try:
        while True:
            ups = tg("getUpdates", {"offset": offset, "timeout": 0, "limit": 100,
                                    "allowed_updates": ["channel_post"]}) or []
            if not ups:
                break
            for u in ups:
                offset = u["update_id"] + 1
                post = u.get("channel_post") or {}
                chat = post.get("chat") or {}
                if str(chat.get("id")) == CHAT_ID or (
                        chat.get("username") and "@" + chat["username"] == CHAT_ID):
                    note_channel_msg(post.get("message_id"))
    except ApiError as e:
        log(f"Uyari: kanal takibi okunamadi ({e.code}); bu calismada devam mesaji eklenmeyecek.")
        _POLL_OK = False
        return
    if offset is not None:
        state["tg_offset"] = offset
    if now - seen > SEEN_REWRITE:
        state["tg_seen_at"] = now
    _POLL_OK = True


def is_last_in_channel(state, msg_id):
    """msg_id kanaldaki en son mesaj mi? Emin olunamiyorsa False."""
    return _POLL_OK and state.get("tg_last_id") is not None and state["tg_last_id"] == msg_id


def tg(method, data=None, files=None):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    payload = {}
    for k, v in (data or {}).items():
        if v is None:
            continue
        payload[k] = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list, bool)) else v
    last = None
    for _ in range(5):
        try:
            with ExitStack() as stack:
                fh = {k: (os.path.basename(p), stack.enter_context(open(p, "rb")))
                      for k, p in (files or {}).items()}
                r = requests.post(url, data=payload, files=fh or None, timeout=600)
        except requests.RequestException as e:
            last = ApiError("telegram", desc=type(e).__name__)
            time.sleep(5)
            continue
        try:
            body = r.json()
        except ValueError:
            body = {}
        if body.get("ok"):
            result = body.get("result")
            if method in SEND_METHODS:
                msgs = result if isinstance(result, list) else [result]
                for m in msgs:
                    note_channel_msg(m.get("message_id"))
            return result
        last = ApiError("telegram", r.status_code, body.get("error_code"), body.get("description", ""))
        if r.status_code == 429:
            time.sleep(int((body.get("parameters") or {}).get("retry_after", 5)) + 1)
            continue
        if r.status_code >= 500:
            time.sleep(5)
            continue
        raise last
    raise last


def tg_edit(method, data):
    try:
        tg(method, data)
    except ApiError as e:
        d = e.desc.lower()
        if "not modified" in d:
            return
        if "not found" in d:
            log("Uyari: duzenlenecek mesaj kanalda bulunamadi.")
            return
        raise


def tg_delete(ids):
    ids = [i for i in ids if i]
    if not ids:
        return
    try:
        tg("deleteMessages", {"chat_id": CHAT_ID, "message_ids": ids})
        forget_channel_msgs(ids)  # bulunamayanlar zaten yok sayilir
        return
    except ApiError:
        pass
    failed = 0
    removed = []
    for i in ids:
        try:
            tg("deleteMessage", {"chat_id": CHAT_ID, "message_id": i})
            removed.append(i)
        except ApiError as e:
            if "not found" in e.desc.lower():
                removed.append(i)  # mesaj zaten yok
            else:
                failed += 1
    forget_channel_msgs(removed)
    if failed:
        log(f"Uyari: {failed} mesaj silinemedi (Telegram 48 saat siniri veya yetki).")


# --------------------------------------------------------------------------- #
# Metin (Telegram uzunluklari UTF-16 birimiyle sayar)
# --------------------------------------------------------------------------- #
def u16len(s):
    return len(s.encode("utf-16-le")) // 2


def u16cut(s, n):
    used = 0
    for i, ch in enumerate(s):
        w = 2 if ord(ch) > 0xFFFF else 1
        if used + w > n:
            return s[:i], s[i:]
        used += w
    return s, ""


def split_caption(caption):
    caption = caption or ""
    if u16len(caption) <= CAPTION_LIMIT:
        return caption, ""
    head, tail = u16cut(caption, CAPTION_LIMIT - 3)
    tail, _ = u16cut(tail, TEXT_LIMIT)
    return head + "...", tail


def build_text(caption, link):
    caption = (caption or "").strip()
    suffix = (f"\n\n{link}" if caption else link) if link else ""
    room = TEXT_LIMIT - u16len(suffix)
    if u16len(caption) > room:
        caption, _ = u16cut(caption, room - 3)
        caption += "..."
    return (caption + suffix) or "-"


def preview(link):
    opts = {"is_disabled": False}
    if link:
        opts["url"] = link
    return opts


# --------------------------------------------------------------------------- #
# Medya isleme
# --------------------------------------------------------------------------- #
def download(url, path):
    try:
        with requests.get(url, stream=True, timeout=120) as r:
            if r.status_code != 200:
                raise ApiError("indirme", r.status_code)
            with open(path, "wb") as fh:
                for chunk in r.iter_content(1 << 20):
                    fh.write(chunk)
    except requests.RequestException as e:
        raise ApiError("indirme", desc=type(e).__name__)


_FF = None                  # None: henuz bakilmadi, "": yok, aksi halde ffmpeg yolu


def ffmpeg_ready():
    """ffmpeg'in yolunu dondurur (yoksa bos metin). Program pip paketiyle hazir
    gelir; paket calismazsa sureyle sinirli olarak apt'den kurulmaya calisilir."""
    global _FF
    if _FF is None:
        _FF = ""
        try:
            import imageio_ffmpeg
            exe = imageio_ffmpeg.get_ffmpeg_exe()
            run([exe, "-version"], 60)
            _FF = exe
        except Exception:
            _FF = shutil.which("ffmpeg") or ""
        if not _FF:
            log("ffmpeg kuruluyor...")
            # Paket sunucusu yavassa calismayi dakikalarca bekletmesin.
            subprocess.run(
                f"sudo timeout -k 10 {FFMPEG_TIMEOUT} sh -c 'apt-get update -qq && "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ffmpeg'",
                shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _FF = shutil.which("ffmpeg") or ""
        if not _FF:
            log("Uyari: ffmpeg kullanilamiyor; kapak ve sikistirma yapilamayacak.")
    return _FF


def run(cmd, timeout=1800):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=timeout, check=True).stdout


def probe(path):
    """Videonun (genislik, yukseklik, sure) bilgisini ffmpeg ciktisindan okur."""
    try:
        # Cikti dosyasi verilmedigi icin ffmpeg bilgiyi yazip hata koduyla cikar.
        out = subprocess.run([ffmpeg_ready(), "-hide_banner", "-i", path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                             timeout=120).stderr.decode("utf-8", "replace")
    except Exception:
        return 0, 0, 0.0
    size = re.search(r"Stream #.*?Video:.*?[ ,](\d{2,5})x(\d{2,5})[ ,\r\n]", out)
    dur = re.search(r"Duration: (\d+):(\d+):(\d+(?:\.\d+)?)", out)
    w, h = (int(size.group(1)), int(size.group(2))) if size else (0, 0)
    d = int(dur.group(1)) * 3600 + int(dur.group(2)) * 60 + float(dur.group(3)) if dur else 0.0
    return w, h, d


VIDEO_SCALE = "scale='if(gt(iw,ih),min(1280,iw),-2)':'if(gt(iw,ih),-2,min(1280,ih))'"
THUMB_SCALE = "scale='if(gt(iw,ih),320,-2)':'if(gt(iw,ih),-2,320)'"


def compress(src, dst, duration):
    if duration <= 0:
        return False
    for factor in (1.0, 0.75):
        total = VIDEO_TARGET * 8 / duration * factor
        abr = 128_000 if total > 1_000_000 else 64_000
        vbr = int(total * 0.97 - abr)
        if vbr < 100_000:
            return False
        try:
            run([ffmpeg_ready(), "-y", "-v", "error", "-i", src, "-vf", VIDEO_SCALE,
                 "-c:v", "libx264", "-preset", "veryfast", "-b:v", str(vbr),
                 "-maxrate", str(int(vbr * 1.3)), "-bufsize", str(vbr * 2),
                 "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", str(abr), "-ac", "2",
                 "-movflags", "+faststart", dst])
        except Exception:
            return False
        if os.path.getsize(dst) <= VIDEO_MAX:
            return True
    return False


def make_thumb(src, dst, from_video=False):
    seeks = (["-ss", "1"], []) if from_video else ([],)
    for seek in seeks:
        for q in (3, 6, 10, 16, 24, 31):
            try:
                run([ffmpeg_ready(), "-y", "-v", "error", *seek, "-i", src, "-frames:v", "1",
                     "-vf", THUMB_SCALE, "-q:v", str(q), "-update", "1", dst], 120)
            except Exception:
                break
            if os.path.exists(dst) and 0 < os.path.getsize(dst) <= THUMB_MAX:
                return True
    return False


def prepare_video(url, thumb_url, tmp, tag):
    """Videoyu indirir; gerekirse sikistirir ve kapak hazirlar.
    49 MB altina indirilemiyorsa None dondurur."""
    if not url:
        return None
    src = os.path.join(tmp, f"{tag}.mp4")
    download(url, src)
    ff = ffmpeg_ready()
    info = {"path": src, "w": 0, "h": 0, "d": 0.0, "thumb": None}
    if ff:
        info["w"], info["h"], info["d"] = probe(src)
    if os.path.getsize(src) > VIDEO_MAX:
        if not ff:
            raise NotReady("buyuk video icin ffmpeg gerekli")
        dst = os.path.join(tmp, f"{tag}_c.mp4")
        log("Video 49 MB'tan buyuk, sikistiriliyor...")
        if not compress(src, dst, info["d"]):
            log("Video sikistirmaya ragmen sinirin uzerinde.")
            return None
        info["path"] = dst
        info["w"], info["h"], info["d"] = probe(dst)
    if ff:
        th = os.path.join(tmp, f"{tag}_t.jpg")
        ok = False
        if thumb_url:
            raw = os.path.join(tmp, f"{tag}_traw")
            try:
                download(thumb_url, raw)
                ok = make_thumb(raw, th)
            except ApiError:
                ok = False
        if not ok:
            ok = make_thumb(info["path"], th, from_video=True)
        if ok:
            info["thumb"] = th
    return info


def video_fields(v):
    f = {"supports_streaming": True}
    if v["w"] and v["h"]:
        f["width"], f["height"] = v["w"], v["h"]
    if v["d"]:
        f["duration"] = max(1, int(round(v["d"])))
    return f


# --------------------------------------------------------------------------- #
# Gonderim
# --------------------------------------------------------------------------- #
def send_single(kind, m, caption):
    data = {"chat_id": CHAT_ID, "caption": caption or None}
    if kind == "photo":
        return tg("sendPhoto", data, {"photo": m["path"]})
    data.update(video_fields(m))
    files = {"video": m["path"]}
    if m.get("thumb"):
        files["thumbnail"] = m["thumb"]
    return tg("sendVideo", data, files)


def send_group(items, caption):
    media, files = [], {}
    for i, (kind, m) in enumerate(items):
        files[f"f{i}"] = m["path"]
        entry = {"type": kind, "media": f"attach://f{i}"}
        if kind == "video":
            entry.update(video_fields(m))
            if m.get("thumb"):
                files[f"t{i}"] = m["thumb"]
                entry["thumbnail"] = f"attach://t{i}"
        if i == 0 and caption:
            entry["caption"] = caption
        media.append(entry)
    return tg("sendMediaGroup", {"chat_id": CHAT_ID, "media": media}, files)


def send_text_only(caption, link):
    return tg("sendMessage", {"chat_id": CHAT_ID, "text": build_text(caption, link),
                              "link_preview_options": preview(link)})


def preview_ready(link):
    """Instagram, Telegram'in onizleme icin okudugu bilgileri sunuyor mu?"""
    try:
        r = requests.get(link, timeout=30,
                         headers={"User-Agent": "TelegramBot (like TwitterBot)"})
    except requests.RequestException:
        return False
    return r.status_code == 200 and "og:image" in r.text


def check_link(post, token, tries):
    """Baglanti gondermeden once gonderinin yasadigini ve onizlemenin hazir
    oldugunu dogrular."""
    try:
        ig_get(post["id"], token, fields="id")
    except ApiError as e:
        if e.status == 400 and e.code == 100:
            if tries < LINK_TRIES:
                raise NotReady("gonderi Instagram'da bulunamadi")
            raise PostGone()
        raise
    link = post.get("permalink") or ""
    if tries < LINK_TRIES and not (link and preview_ready(link)):
        raise NotReady("baglanti onizlemesi hazir degil")


def send_post(post, token, tries=LINK_TRIES):
    """tries: bu gonderi icin kacinci deneme oldugu (1'den baslar)."""
    caption = post.get("caption") or ""
    link = post.get("permalink") or ""
    record = {"msg_ids": [], "caption_msg_id": None, "extra_msg_id": None,
              "is_text_only": False, "caption_hash": sha(caption),
              "ts": post.get("timestamp", ""), "link": link}

    if post["media_type"] == "CAROUSEL_ALBUM":
        items = (ig_get(f"{post['id']}/children", token, fields=CHILD_FIELDS).get("data") or [])[:10]
    else:
        items = [post]

    if tries < MEDIA_TRIES and (not items or any(not it.get("media_url") for it in items)):
        raise NotReady("Instagram medyayi henuz vermedi")

    with tempfile.TemporaryDirectory() as tmp:
        prepared = []
        for i, it in enumerate(items):
            if it.get("media_type") == "VIDEO":
                try:
                    v = prepare_video(it.get("media_url"), it.get("thumbnail_url"), tmp, f"v{i}")
                except NotReady:
                    if tries < MEDIA_TRIES:
                        raise
                    v = None
                if v:
                    prepared.append(("video", v))
            elif it.get("media_url"):
                p = os.path.join(tmp, f"p{i}.jpg")
                download(it["media_url"], p)
                prepared.append(("photo", {"path": p}))

        if not prepared:
            # Video cok buyuk veya medya API'de yok (or. telifli muzik): metin + baglanti
            check_link(post, token, tries)
            msg = send_text_only(caption, link)
            record.update(msg_ids=[msg["message_id"]], caption_msg_id=msg["message_id"],
                          is_text_only=True)
            return record

        head, tail = split_caption(caption)
        if len(prepared) == 1:
            msgs = [send_single(prepared[0][0], prepared[0][1], head)]
        else:
            msgs = send_group(prepared, head)
        record["msg_ids"] = [m["message_id"] for m in msgs]
        record["caption_msg_id"] = record["msg_ids"][0]

    if tail:
        extra = tg("sendMessage", {"chat_id": CHAT_ID, "text": tail})["message_id"]
        record["extra_msg_id"] = extra
        record["msg_ids"].append(extra)
    return record


def sync_edit(rec, post, state=None):
    caption = post.get("caption") or ""
    if rec["is_text_only"]:
        tg_edit("editMessageText", {"chat_id": CHAT_ID, "message_id": rec["caption_msg_id"],
                                    "text": build_text(caption, rec.get("link", "")),
                                    "link_preview_options": preview(rec.get("link", ""))})
    else:
        head, tail = split_caption(caption)
        tg_edit("editMessageCaption", {"chat_id": CHAT_ID, "message_id": rec["caption_msg_id"],
                                       "caption": head})
        extra = rec.get("extra_msg_id")
        if tail and extra:
            tg_edit("editMessageText", {"chat_id": CHAT_ID, "message_id": extra, "text": tail})
        elif tail:
            # Devam mesaji yalnizca gonderinin hemen altina dusecekse eklenir;
            # arada baska mesaj varsa (veya emin olunamiyorsa) eklenmez.
            if state is not None and is_last_in_channel(state, max(rec["msg_ids"])):
                new = tg("sendMessage", {"chat_id": CHAT_ID, "text": tail})["message_id"]
                rec["extra_msg_id"] = new
                rec["msg_ids"].append(new)
            else:
                log("Bilgi: arada baska mesaj var; devam mesaji eklenmedi, aciklama kisaltilmis kaldi.")
        elif extra:
            tg_delete([extra])
            rec["msg_ids"] = [m for m in rec["msg_ids"] if m != extra]
            rec["extra_msg_id"] = None
    rec["caption_hash"] = sha(caption)


# --------------------------------------------------------------------------- #
# Ana akis
# --------------------------------------------------------------------------- #
def sync(state, token):
    global _STATE
    _STATE = state
    poll_channel(state)
    if time.time() - state.get("token_at", 0) > REFRESH_AFTER:
        try:
            token = refresh_token(state, token)
        except ApiError as e:
            log(f"Uyari: otomatik token yenileme basarisiz (kod={e.code}).")

    data = ig_get(media_list_path(token), token, fields=FIELDS, limit=TRACK).get("data") or []
    data.sort(key=lambda p: p.get("timestamp", ""))
    posts = state.setdefault("posts", {})
    fails = state.setdefault("fail", {})
    waits = state.setdefault("wait", {})
    code = 0

    # Listeden dusen (silinen) gonderilerin bekleme kaydini temizle
    listed = {p["id"] for p in data}
    for pid in [k for k in waits if k not in listed]:
        del waits[pid]

    if not state.get("init"):
        state["init"] = True
        stamps = [p.get("timestamp", "") for p in data]
        if os.environ.get("SYNC_LATEST_ON_INIT", "").lower() == "true" and stamps:
            state["last_ts"] = stamps[-2] if len(stamps) > 1 else ""
            log("Ilk calistirma: yalnizca en son gonderi aktarilacak.")
        else:
            state["last_ts"] = stamps[-1] if stamps else ""
            log("Ilk calistirma: baslangic noktasi kaydedildi, gecmis gonderiler aktarilmadi.")

    # 1) Yeni gonderiler (eskiden yeniye)
    sent = edited = deleted = 0
    for p in data:
        pid = p["id"]
        if p.get("timestamp", "") <= state["last_ts"] or pid in posts:
            continue
        if p.get("media_type") not in SUPPORTED:
            state["last_ts"] = p["timestamp"]
            continue
        tries = waits.get(pid, 0) + 1
        try:
            posts[pid] = send_post(p, token, tries)
            state["last_ts"] = p["timestamp"]
            fails.pop(pid, None)
            waits.pop(pid, None)
            sent += 1
        except NotReady as e:
            waits[pid] = tries
            log(f"Bilgi: gonderi bekletiliyor (deneme {tries}/{LINK_TRIES}): {e}")
            break  # sirayi korumak icin daha yenileri de bekler
        except PostGone:
            waits.pop(pid, None)
            fails.pop(pid, None)
            state["last_ts"] = p["timestamp"]
            log("Bilgi: gonderi Instagram'dan silinmis, aktarilmadi.")
        except Exception as e:  # noqa: BLE001
            n = fails.get(pid, 0) + 1
            fails[pid] = n
            msg = str(e) if isinstance(e, ApiError) else type(e).__name__
            log(f"Hata: gonderi aktarilamadi (deneme {n}/{MAX_FAIL}): {msg}")
            if n >= MAX_FAIL:
                state["last_ts"] = p["timestamp"]
                fails.pop(pid, None)
                waits.pop(pid, None)
                log("Gonderi atlandi.")
            code = 1
            break  # sirayi korumak icin daha yenileri sonraki calistirmaya kalir

    # 2) Aciklama duzenlemeleri
    by_id = {p["id"]: p for p in data}
    for pid, rec in posts.items():
        p = by_id.get(pid)
        if not p:
            continue
        rec.pop("miss", None)
        if sha(p.get("caption") or "") != rec["caption_hash"]:
            try:
                sync_edit(rec, p, state)
                edited += 1
            except ApiError as e:
                log(f"Hata: aciklama guncellenemedi: {e}")
                code = 1

    # 3) Silinen / arsivlenen gonderiler
    if data:
        oldest = data[0].get("timestamp", "")
        full = len(data) >= TRACK
        for pid in [k for k in posts if k not in by_id]:
            rec = posts[pid]
            try:
                ig_get(pid, token, fields="id")
                exists = True
            except ApiError as e:
                if e.status == 400 and e.code == 100:
                    exists = False
                else:
                    log("Uyari: silme dogrulamasi yapilamadi, sonra tekrar denenecek.")
                    continue
            if exists and full and rec.get("ts", "") < oldest:
                del posts[pid]  # yalnizca son 25'ten yaslandi, silinmedi
                continue
            rec["miss"] = rec.get("miss", 0) + 1
            if rec["miss"] >= MISS_CONFIRM:
                tg_delete(rec["msg_ids"])
                del posts[pid]
                deleted += 1

    # Yalnizca en yeni 25 kaydi tut
    if len(posts) > TRACK:
        for pid in sorted(posts, key=lambda k: posts[k].get("ts", ""))[:len(posts) - TRACK]:
            del posts[pid]

    log(f"Ozet: yeni={sent} duzenlenen={edited} silinen={deleted}")
    return code


def ffmpeg_selftest():
    """Kucuk bir deneme videosu uretip kapak ve sikistirma adimlarini dener."""
    if not ffmpeg_ready():
        return False
    with tempfile.TemporaryDirectory() as tmp:
        src, dst, th = (os.path.join(tmp, n) for n in ("a.mp4", "b.mp4", "t.jpg"))
        try:
            run([ffmpeg_ready(), "-y", "-v", "error", "-f", "lavfi", "-i",
                 "testsrc=size=360x640:rate=25:duration=2", "-f", "lavfi", "-i",
                 "sine=duration=2", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                 "-c:a", "aac", src], 120)
        except Exception:
            return False
        w, h, d = probe(src)
        return ((w, h) == (360, 640) and d > 1 and compress(src, dst, d)
                and make_thumb(src, th, from_video=True))


def check(token):
    """Kanala hicbir sey gondermeden baglantilari ve yetkileri dogrular."""
    ok = True
    try:
        data = ig_get(media_list_path(token), token, fields="id", limit=TRACK).get("data") or []
        log(f"Instagram: OK ({len(data)} gonderi okunabildi).")
    except ApiError as e:
        log(f"Instagram: HATA {e}")
        ok = False
    try:
        me = tg("getMe")
        log("Telegram bot token: OK.")
        member = tg("getChatMember", {"chat_id": CHAT_ID, "user_id": me["id"]})
        status = member.get("status")
        log(f"Telegram kanal erisimi: OK (durum={status}).")
        if status != "administrator":
            log("Telegram: HATA bot kanalda yonetici degil.")
            ok = False
        for perm in ("can_post_messages", "can_edit_messages", "can_delete_messages"):
            val = bool(member.get(perm))
            log(f"  {perm}: {'evet' if val else 'HAYIR'}")
            ok = ok and val
    except ApiError as e:
        log(f"Telegram: HATA {e}")
        ok = False
    log("Video araci: " + ("OK." if ffmpeg_selftest() else
                           "calismiyor (videolar kapaksiz gider)."))
    log("SONUC: " + ("her sey hazir." if ok else "duzeltilmesi gereken sorun var."))
    return 0 if ok else 1


def main():
    global BOT_TOKEN, CHAT_ID
    mode = sys.argv[1] if len(sys.argv) > 1 else "sync"
    key = os.environ.get("STATE_KEY", "").strip()
    BOT_TOKEN = os.environ.get("TG_BOT_TOKEN", "").strip()
    CHAT_ID = os.environ.get("TG_CHAT_ID", "").strip()
    for v in (key, BOT_TOKEN, CHAT_ID):
        mask(v)
    if not key:
        sys.exit("Hata: STATE_KEY tanimli degil.")
    try:
        fernet = Fernet(key.encode())
    except ValueError:
        sys.exit("Hata: STATE_KEY gecerli bir Fernet anahtari degil.")

    state = load_state(fernet)
    before = canon(state) if state is not None else None
    if state is None:
        state = {"v": 1, "init": False, "last_ts": "", "posts": {}, "fail": {}}

    code = 0
    try:
        token = get_token(state)
        if mode == "refresh":
            refresh_token(state, token)
        elif mode == "check":
            code = check(token)
        elif mode == "sync":
            if not BOT_TOKEN or not CHAT_ID:
                sys.exit("Hata: TG_BOT_TOKEN veya TG_CHAT_ID tanimli degil.")
            code = sync(state, token)
        else:
            sys.exit("Kullanim: python bot.py [sync|refresh|check]")
    except ApiError as e:
        log(f"Hata: {e}")
        code = 1
    finally:
        if canon(state) != before:
            save_state(fernet, state)
            log("Durum dosyasi guncellendi.")
        else:
            log("Degisiklik yok.")
    sys.exit(code)


if __name__ == "__main__":
    main()
