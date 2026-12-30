/* ==========================================================================
   XHS 9.57.0 Console · Interactive Response Visualizer & Image-Text Linkage
   Zero external dependencies · Supports Homefeed, Search, ImageFeed Detail,
   Comments/SubComments, User Profile/Search, Generic Media-Context Linkage,
   Interactive Collapsible JSON Tree & Fullscreen Image-Text Lightbox.
   ========================================================================== */
(function (global) {
  "use strict";

  const XHS_CDN_RE = /(?:^|\.)(?:xhscdn\.com|xiaohongshu\.com|rednotecdn\.com|rnote\.com)$/i;
  const IMG_EXT_RE = /\.(?:jpe?g|png|webp|gif|bmp|avif|heif|heic|svg)(?:[?#]|$)/i;
  const VID_EXT_RE = /\.(?:mp4|m3u8|webm|mov)(?:[?#]|$)/i;
  const FMT_UNSUPPORTED_RE = /\/format\/(?:heif|heic|rvif|avif)(?=[/|&?]|$)/i;
  const MEDIA_KEY_HINT_RE = /(?:img|image|avatar|cover|thumb|pic|photo|icon|poster|banner|frame|logo|portrait)/i;
  const TEXT_FIELD_PRIORITY = [
    "title", "display_title", "name", "nickname", "desc", "content", "text",
    "subtitle", "sub_title", "msg", "message", "label", "word", "keyword",
    "category_name", "price", "ip_location", "location", "red_id", "id", "userid",
  ];

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHttpUrl(u) {
    const s = String(u || "").trim();
    if (!s) return "";
    if (/^https?:\/\//i.test(s) || s.startsWith("/api/media/proxy?")) return s;
    if (s.startsWith("//")) return "https:" + s;
    return "";
  }

  function isXhsMediaHost(url) {
    try {
      const host = new URL(url, global.location ? global.location.origin : "http://127.0.0.1").hostname;
      return XHS_CDN_RE.test(host);
    } catch {
      return false;
    }
  }

  function rewriteImgFormat(url, fmt) {
    if (!url) return "";
    return String(url).replace(FMT_UNSUPPORTED_RE, `/format/${fmt}`);
  }

  function buildMediaProxyUrl(rawUrl, fileid, fmt, ctx) {
    const qs = new URLSearchParams();
    if (rawUrl) qs.set("url", rawUrl);
    if (fileid) qs.set("fileid", String(fileid).replace(/^\/+/, ""));
    if (fmt) qs.set("format", fmt);
    if (ctx && ctx.sessionName) qs.set("session_name", ctx.sessionName);
    if (ctx && ctx.proxyMode) qs.set("proxy_mode", ctx.proxyMode);
    if (ctx && ctx.proxyMode === "custom" && ctx.customProxy) qs.set("proxy", ctx.customProxy);
    return `/api/media/proxy?${qs.toString()}`;
  }

  function isSafeFileId(fid) {
    const s = String(fid || "").trim().replace(/^\/+/, "");
    return /^[A-Za-z0-9][A-Za-z0-9_./-]{4,220}$/.test(s) && !s.includes("..") && !s.includes("://");
  }

  function normalizeImageObject(raw, ctx) {
    if (!raw) return null;
    if (typeof raw === "string") {
      const u = safeHttpUrl(raw);
      if (!u) return null;
      const cands = buildImageCandidates({ url: u }, ctx);
      return {
        primary: cands[0] || u,
        fallbacks: cands.slice(1),
        originalUrl: u,
        width: 0,
        height: 0,
        fileid: "",
        rgb: "",
        livePhotoUrl: "",
      };
    }
    if (typeof raw !== "object") return null;
    const ml = raw.url_multi_level && typeof raw.url_multi_level === "object" ? raw.url_multi_level : {};
    const primaryRaw = safeHttpUrl(
      raw.url || raw.url_size_large || ml.medium || ml.high || ml.low || raw.original || raw.image || raw.thumbnail || raw.first_frame || ""
    );
    const largeRaw = safeHttpUrl(raw.url_size_large || ml.high || raw.original || raw.url || "");
    const fid = isSafeFileId(raw.fileid || raw.trace_id || "") ? String(raw.fileid || raw.trace_id).replace(/^\/+/, "") : "";
    if (!primaryRaw && !fid) return null;

    const cands = buildImageCandidates({
      url: primaryRaw,
      large: largeRaw,
      original: safeHttpUrl(raw.original || ""),
      fileid: fid,
    }, ctx);

    let livePhotoUrl = "";
    if (raw.live_photo && typeof raw.live_photo === "object") {
      const lpStreams = extractVideoStreams(raw.live_photo);
      if (lpStreams.length) livePhotoUrl = lpStreams[0].url;
    }

    let rgb = "";
    if (typeof raw.rgb === "string" && /^0x[0-9a-f]{6}$/i.test(raw.rgb.trim())) {
      rgb = "#" + raw.rgb.trim().slice(2);
    } else if (typeof raw.rgb === "string" && /^#[0-9a-f]{6}$/i.test(raw.rgb.trim())) {
      rgb = raw.rgb.trim();
    }

    return {
      primary: cands[0] || primaryRaw,
      fallbacks: cands.slice(1),
      originalUrl: largeRaw || primaryRaw || cands[0] || "",
      width: Number(raw.width || (raw.origin_img && raw.origin_img.width) || 0) || 0,
      height: Number(raw.height || (raw.origin_img && raw.origin_img.height) || 0) || 0,
      fileid: fid,
      rgb,
      livePhotoUrl,
    };
  }

  function buildImageCandidates(info, ctx) {
    const out = [];
    const push = (u) => {
      if (u && !out.includes(u)) out.push(u);
    };
    const u = info.url || "";
    const large = info.large || "";
    const orig = info.original || "";
    const fid = info.fileid || "";

    if (u) {
      push(rewriteImgFormat(u, "webp"));
      if (FMT_UNSUPPORTED_RE.test(u)) push(rewriteImgFormat(u, "jpg"));
    }
    if (large && large !== u) {
      push(rewriteImgFormat(large, "webp"));
      if (FMT_UNSUPPORTED_RE.test(large)) push(rewriteImgFormat(large, "jpg"));
    }
    if (fid) {
      push(`https://sns-img-qc.xhscdn.com/${fid}?imageView2/2/w/960/format/webp`);
      push(`https://ci.xiaohongshu.com/${fid}?imageView2/2/w/960/format/jpg`);
    }
    if (orig && orig !== u && orig !== large) {
      push(rewriteImgFormat(orig, "jpg"));
    }
    const proxyTarget = u || large || orig;
    if (proxyTarget && isXhsMediaHost(proxyTarget)) {
      push(buildMediaProxyUrl(proxyTarget, fid, "webp", ctx));
      push(buildMediaProxyUrl(proxyTarget, fid, "jpg", ctx));
    } else if (fid) {
      push(buildMediaProxyUrl("", fid, "jpg", ctx));
    }
    return out;
  }

  function extractVideoStreams(videoObj) {
    if (!videoObj || typeof videoObj !== "object") return [];
    const streams = [];
    const seen = new Set();
    const pushStream = (url, codec, quality, width, height, duration, size) => {
      const u = safeHttpUrl(url);
      if (!u || seen.has(u)) return;
      seen.add(u);
      streams.push({
        url: u,
        codec: codec || "mp4",
        quality: quality || "",
        width: Number(width || 0) || 0,
        height: Number(height || 0) || 0,
        duration: Number(duration || 0) || 0,
        size: Number(size || 0) || 0,
      });
    };

    const media = videoObj.media && typeof videoObj.media === "object" ? videoObj.media : videoObj;
    const vmeta = media.video && typeof media.video === "object" ? media.video : {};
    const st = media.stream && typeof media.stream === "object" ? media.stream : {};
    // Prefer H264 MP4 first for widest Windows/Chrome playback support
    for (const codecKey of ["h264", "h265", "av1", "h266"]) {
      const arr = Array.isArray(st[codecKey]) ? st[codecKey] : [];
      arr.forEach((s) => {
        if (!s || typeof s !== "object") return;
        const durSec = s.duration ? (s.duration > 3600 ? Math.round(s.duration / 1000) : s.duration) : (vmeta.duration || 0);
        const q = s.quality_type || (s.opaque1 && s.opaque1.quality_grade_fallback) || s.stream_desc || codecKey.toUpperCase();
        pushStream(s.master_url, codecKey.toUpperCase(), q, s.width || vmeta.width, s.height || vmeta.height, durSec, s.size);
        if (Array.isArray(s.backup_urls)) {
          s.backup_urls.slice(0, 1).forEach((bu) => {
            pushStream(bu, `${codecKey.toUpperCase()}-备`, q, s.width || vmeta.width, s.height || vmeta.height, durSec, s.size);
          });
        }
      });
    }
    if (vmeta.opaque1 && vmeta.opaque1.default_screencast_stream) {
      pushStream(
        vmeta.opaque1.default_screencast_stream,
        "MP4",
        "默认流",
        vmeta.width,
        vmeta.height,
        vmeta.duration || 0,
        0
      );
    }
    if (typeof videoObj.url === "string") {
      pushStream(videoObj.url, "MP4", "直链", videoObj.width, videoObj.height, videoObj.duration || 0, 0);
    }
    return streams;
  }

  function extractVideoInfo(noteObj, ctx) {
    const v = noteObj && (noteObj.video_info_v2 || noteObj.video);
    if (!v || typeof v !== "object") return null;
    const streams = extractVideoStreams(v);
    const vmeta = (v.media && v.media.video) || {};
    const imgObj = v.image && typeof v.image === "object" ? v.image : {};
    const poster = normalizeImageObject(
      imgObj.first_frame || imgObj.thumbnail || imgObj.thumbnail_dim || "",
      ctx
    );
    const duration = Number(vmeta.duration || (v.capa && v.capa.duration) || (streams[0] && streams[0].duration) || 0) || 0;
    if (!streams.length && !poster && !duration) return null;
    return {
      streams,
      poster,
      duration,
      width: Number(vmeta.width || (streams[0] && streams[0].width) || 0) || 0,
      height: Number(vmeta.height || (streams[0] && streams[0].height) || 0) || 0,
    };
  }

  function formatCount(n) {
    if (n === null || n === undefined || n === "") return "0";
    if (typeof n === "string") {
      const t = n.trim();
      if (!t) return "0";
      if (!/^\d+$/.test(t)) return t;
      n = Number(t);
    }
    const num = Number(n);
    if (!Number.isFinite(num)) return String(n);
    if (num >= 100000000) return (num / 100000000).toFixed(1).replace(/\.0$/, "") + "亿";
    if (num >= 10000) return (num / 10000).toFixed(1).replace(/\.0$/, "") + "万";
    return String(Math.round(num));
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.round(Number(sec || 0)));
    if (!s) return "";
    const m = Math.floor(s / 60);
    const r = s % 60;
    return `${m}:${r < 10 ? "0" : ""}${r}`;
  }

  function formatTime(ts) {
    if (!ts) return "";
    let n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return String(ts);
    if (n < 1e12) n *= 1000;
    const d = new Date(n);
    if (Number.isNaN(d.getTime())) return String(ts);
    const pad = (x) => (x < 10 ? "0" + x : String(x));
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function normalizeUser(u, ctx) {
    if (!u || typeof u !== "object") return { id: "", nickname: "匿名用户", avatar: null, redId: "", ipLocation: "" };
    const avatarRaw = u.imageb || u.images || u.image || u.avatar || "";
    const avatar = normalizeImageObject(avatarRaw, ctx);
    return {
      id: String(u.userid || u.user_id || u.id || ""),
      nickname: String(u.nickname || u.name || u.nick_name || "未命名用户"),
      avatar,
      redId: String(u.red_id || ""),
      ipLocation: String(u.ip_location || u.location || ""),
      followed: Boolean(u.followed),
      verified: Boolean(u.red_official_verified || u.show_red_official_verify_icon || Number(u.red_official_verify_type || 0) > 0),
    };
  }

  function normalizeNote(rawNote, parentUser, jsonPath, ctx) {
    if (!rawNote || typeof rawNote !== "object") return null;
    const user = normalizeUser(rawNote.user || parentUser, ctx);
    const rawImgs = Array.isArray(rawNote.images_list)
      ? rawNote.images_list
      : (Array.isArray(rawNote.image_list) ? rawNote.image_list : []);
    const images = rawImgs.map((im) => normalizeImageObject(im, ctx)).filter(Boolean);
    const video = extractVideoInfo(rawNote, ctx);
    if (!images.length && video && video.poster) {
      images.push(video.poster);
    }
    if (!images.length && rawNote.cover) {
      const c = normalizeImageObject(rawNote.cover, ctx);
      if (c) images.push(c);
    }
    const tags = [];
    if (Array.isArray(rawNote.hash_tag)) {
      rawNote.hash_tag.forEach((t) => {
        const nm = typeof t === "string" ? t : (t && (t.name || t.title));
        if (nm && !tags.includes(nm)) tags.push(String(nm));
      });
    }
    const cornerTags = [];
    const cRaw = rawNote.corner_tag_info || rawNote.corner_tag;
    if (Array.isArray(cRaw)) {
      cRaw.forEach((ct) => {
        const rawTxt = typeof ct === "string" ? ct : (ct && (ct.text || ct.title));
        const txt = String(rawTxt || "").trim();
        if (!txt) return;
        // Skip opaque base64/token payloads (e.g. internal encrypted tags) from badge pills
        if (/^[A-Za-z0-9+/=_-]{40,}$/.test(txt)) return;
        if (!cornerTags.includes(txt)) cornerTags.push(txt);
      });
    }
    const category = (rawNote.recommend && rawNote.recommend.category_name) || "";
    const title = String(rawNote.title || rawNote.display_title || rawNote.name || "").trim();
    const desc = String(rawNote.desc || "").trim();
    const isVideo = rawNote.type === "video" || Boolean(video && video.streams.length);
    const hasLivePhoto = images.some((im) => Boolean(im.livePhotoUrl));

    return {
      id: String(rawNote.id || rawNote.note_id || ""),
      type: isVideo ? "video" : "normal",
      isVideo,
      hasLivePhoto,
      isAds: Boolean(rawNote.is_ads),
      title: title || (desc ? desc.split(/\r?\n/)[0].slice(0, 36) : "(无标题笔记)"),
      rawTitle: title,
      desc,
      user,
      images,
      cover: images[0] || null,
      video,
      likes: Number(rawNote.liked_count ?? rawNote.likes ?? 0) || 0,
      collects: Number(rawNote.collected_count ?? 0) || 0,
      comments: Number(rawNote.comments_count ?? 0) || 0,
      shares: Number(rawNote.shared_count ?? 0) || 0,
      timestamp: rawNote.time || rawNote.timestamp || rawNote.last_update_time || 0,
      ipLocation: String(rawNote.ip_location || ""),
      xsecToken: String(rawNote.xsec_token || ""),
      category,
      tags,
      cornerTags,
      shareLink: (rawNote.share_info && rawNote.share_info.link) || "",
      jsonPath: jsonPath || "data",
      _raw: rawNote,
    };
  }

  // ==========================================================================
  // Response Classifier & Normalizer (Auto-detects XHS API structures)
  // ==========================================================================
  function unwrapPayload(input) {
    if (!input || typeof input !== "object") return input;
    // Support CLI dump wrappers like { summary: {...}, response: { code: 0, data: ... } }
    if (input.response && typeof input.response === "object" && input.data === undefined && input.code === undefined) {
      return input.response;
    }
    // Support /api/xhs/call full wrapper if user pastes it directly
    if (input.json && typeof input.json === "object" && input.request_headers && input.data === undefined) {
      return input.json;
    }
    return input;
  }

  function analyzeResponse(rawJson, meta) {
    const json = unwrapPayload(rawJson);
    const ctx = meta || {};
    const urlPath = String(ctx.url || "");
    if (!json || typeof json !== "object") {
      return { kind: "empty", title: "无结构化数据", json };
    }

    const code = json.code;
    const success = json.success;
    const msg = json.msg || json.message || "";
    const data = json.data;

    // 1. Note Detail (imagefeed / detailfeed: data = [{ user, note_list: [...] }] OR single note object)
    if (Array.isArray(data) && data.length && data.some((x) => x && typeof x === "object" && Array.isArray(x.note_list))) {
      const notes = [];
      data.forEach((grp, gi) => {
        if (!grp || !Array.isArray(grp.note_list)) return;
        grp.note_list.forEach((rn, ni) => {
          const n = normalizeNote(rn, grp.user, `data[${gi}].note_list[${ni}]`, ctx);
          if (n) notes.push(n);
        });
      });
      if (notes.length) {
        return {
          kind: "note_detail",
          badge: `笔记详情 · ${notes.length} 篇`,
          code, success, msg,
          notes,
          json,
        };
      }
    }
    if (data && typeof data === "object" && !Array.isArray(data) && (Array.isArray(data.images_list) || Array.isArray(data.image_list)) && (data.desc !== undefined || data.title !== undefined)) {
      const n = normalizeNote(data, data.user, "data", ctx);
      if (n) {
        return {
          kind: "note_detail",
          badge: `笔记详情 · ${n.images.length} 图`,
          code, success, msg,
          notes: [n],
          json,
        };
      }
    }

    // 2. Comment List / Sub-comments (data.comments[])
    if (data && typeof data === "object" && Array.isArray(data.comments)) {
      const comments = data.comments.map((c, idx) => normalizeComment(c, `data.comments[${idx}]`, ctx)).filter(Boolean);
      const noteId = String(
        (comments[0] && comments[0].noteId)
        || extractUrlParam(urlPath, "note_id")
        || ""
      );
      return {
        kind: "comment_list",
        badge: `评论列表 · ${comments.length} 条`,
        code, success, msg,
        comments,
        totalCount: Number(data.comment_count ?? data.total_count ?? comments.length) || comments.length,
        cursor: String(data.cursor || ""),
        hasMore: Boolean(data.has_more),
        noteId,
        isSubComments: urlPath.includes("sub_comments"),
        json,
      };
    }

    // 3. Note Feed — Homefeed (data = [note, ...])
    if (Array.isArray(data) && data.length && data.some((x) => x && typeof x === "object" && (x.images_list || x.model_type === "note" || x.display_title || x.video_info_v2))) {
      const notes = [];
      let skipped = 0;
      data.forEach((item, idx) => {
        if (!item || typeof item !== "object") return;
        const rn = item.note && typeof item.note === "object" ? item.note : item;
        if (!rn.id && !rn.images_list && !rn.title && !rn.display_title) {
          skipped += 1;
          return;
        }
        const n = normalizeNote(rn, item.user, `data[${idx}]`, ctx);
        if (n) notes.push(n);
      });
      if (notes.length) {
        return {
          kind: "note_feed",
          sourceKind: "homefeed",
          badge: `推荐笔记流 · ${notes.length} 篇`,
          code, success, msg,
          notes,
          skipped,
          relatedQueries: [],
          cursor: "",
          hasMore: true,
          json,
        };
      }
    }

    // 4. Search Notes (data.items[] containing item.note) OR Posted Notes (data.notes[])
    if (data && typeof data === "object" && (Array.isArray(data.items) || Array.isArray(data.notes))) {
      const rawList = Array.isArray(data.items) ? data.items : data.notes;
      const keyName = Array.isArray(data.items) ? "items" : "notes";
      const noteCandidates = [];
      const relatedQueries = [];
      let skipped = 0;

      rawList.forEach((it, idx) => {
        if (!it || typeof it !== "object") return;
        if (it.note && typeof it.note === "object") {
          const n = normalizeNote(it.note, it.user, `data.${keyName}[${idx}].note`, ctx);
          if (n) noteCandidates.push(n);
          return;
        }
        if (it.model_type === "hot_query" || it.model_type === "rec_query" || it.hot_query || it.rec_query) {
          const qBlock = it.hot_query || it.rec_query || it;
          const qArr = qBlock.queries || qBlock.items || qBlock.words || [];
          if (Array.isArray(qArr)) {
            qArr.forEach((q) => {
              const kw = typeof q === "string" ? q : (q && (q.name || q.word || q.search_word || q.title));
              if (kw && !relatedQueries.includes(kw)) relatedQueries.push(String(kw));
            });
          }
          skipped += 1;
          return;
        }
        if (it.images_list || it.cover || it.display_title || it.video_info_v2) {
          const n = normalizeNote(it, it.user, `data.${keyName}[${idx}]`, ctx);
          if (n) {
            noteCandidates.push(n);
            return;
          }
        }
        skipped += 1;
      });

      if (noteCandidates.length) {
        return {
          kind: "note_feed",
          sourceKind: keyName === "items" ? "search" : "notes",
          badge: `${keyName === "items" ? "搜索结果" : "笔记列表"} · ${noteCandidates.length} 篇`,
          code, success, msg,
          notes: noteCandidates,
          skipped,
          relatedQueries: relatedQueries.slice(0, 16),
          searchRequestId: String(data.search_request_id || ""),
          cursor: String(data.cursor || ""),
          hasMore: data.has_more !== undefined ? Boolean(data.has_more) : true,
          json,
        };
      }
    }

    // 5. User Search List (data.users[] or data.items[] of users)
    const userArr = data && typeof data === "object"
      ? (Array.isArray(data.users) ? data.users
        : (Array.isArray(data.items) && data.items.length && data.items.some((x) => x && (x.userid || x.red_id || x.fans !== undefined) && !x.note)
          ? data.items
          : (Array.isArray(data) && data.length && data.some((x) => x && (x.userid || x.red_id) && !x.images_list) ? data : null)))
      : null;
    if (userArr && userArr.length) {
      const users = userArr.map((u, idx) => normalizeUserCard(u, `data.users[${idx}]`, ctx)).filter(Boolean);
      if (users.length) {
        return {
          kind: "user_list",
          badge: `用户列表 · ${users.length} 人`,
          code, success, msg,
          users,
          hasMore: Boolean(data && data.has_more),
          cursor: String((data && data.cursor) || ""),
          json,
        };
      }
    }

    // 6. Single User Profile (user/me, user/info)
    if (data && typeof data === "object" && !Array.isArray(data) && (data.userid || data.red_id) && (data.nickname !== undefined || data.fans !== undefined || data.follows !== undefined)) {
      return {
        kind: "user_profile",
        badge: `用户资料 · ${data.nickname || data.red_id || data.userid}`,
        code, success, msg,
        profile: normalizeUserProfile(data, ctx),
        json,
      };
    }

    // 7. Generic Smart Media-Context & Structured Visualizer
    const mediaNodes = extractGenericMediaNodes(json, ctx, 80);
    const primaryArray = findPrimaryObjectArray(json);
    return {
      kind: "generic_visual",
      badge: mediaNodes.length
        ? `智能图文 · ${mediaNodes.length} 个媒体`
        : (primaryArray ? `结构化列表 · ${primaryArray.items.length} 项` : "结构化响应"),
      code, success, msg,
      mediaNodes,
      primaryArray,
      stats: computeJsonStats(json),
      json,
    };
  }

  function normalizeComment(c, jsonPath, ctx) {
    if (!c || typeof c !== "object") return null;
    const pics = Array.isArray(c.pictures)
      ? c.pictures.map((p) => normalizeImageObject(p, ctx)).filter(Boolean)
      : [];
    const subs = Array.isArray(c.sub_comments)
      ? c.sub_comments.map((sc, si) => normalizeComment(sc, `${jsonPath}.sub_comments[${si}]`, ctx)).filter(Boolean)
      : [];
    const showTags = Array.isArray(c.show_tags) ? c.show_tags.map(String) : [];
    const tgt = c.target_comment && typeof c.target_comment === "object"
      ? {
          id: String(c.target_comment.id || ""),
          nickname: String((c.target_comment.user && (c.target_comment.user.nickname || c.target_comment.user.name)) || ""),
          content: String(c.target_comment.content || ""),
        }
      : null;
    return {
      id: String(c.id || ""),
      noteId: String(c.note_id || ""),
      content: String(c.content || ""),
      user: normalizeUser(c.user, ctx),
      likeCount: Number(c.like_count ?? 0) || 0,
      time: c.time || 0,
      ipLocation: String(c.ip_location || ""),
      pictures: pics,
      showTags,
      subCommentCount: Number(c.sub_comment_count ?? subs.length) || 0,
      subComments: subs,
      targetComment: tgt,
      jsonPath,
      _raw: c,
    };
  }

  function normalizeUserCard(raw, jsonPath, ctx) {
    if (!raw || typeof raw !== "object") return null;
    const u = raw.user && typeof raw.user === "object" ? raw.user : raw;
    const base = normalizeUser(u, ctx);
    const previews = [];
    const preList = u.pre_image_list || u.noteList || u.notes || [];
    if (Array.isArray(preList)) {
      preList.slice(0, 4).forEach((item) => {
        const im = typeof item === "string"
          ? normalizeImageObject(item, ctx)
          : normalizeImageObject(item && (item.url || item.cover || (item.images_list && item.images_list[0])), ctx);
        if (im) previews.push(im);
      });
    }
    return {
      ...base,
      desc: String(u.desc || u.sub_title || u.reason || u.recommend_tag || ""),
      fans: u.fans ?? u.fan_number ?? "",
      follows: u.follows ?? "",
      likes: u.likes ?? u.nlikes ?? u.liked ?? "",
      notesCount: u.ndiscovery ?? u.note_number ?? "",
      verifyText: String(u.red_official_verify_content || u.recommend_tag || ""),
      previews,
      jsonPath,
      _raw: raw,
    };
  }

  function normalizeUserProfile(d, ctx) {
    const base = normalizeUser(d, ctx);
    const interactions = Array.isArray(d.interactions) ? d.interactions : [];
    const tags = [];
    if (Array.isArray(d.tags)) {
      d.tags.forEach((t) => {
        const nm = typeof t === "string" ? t : (t && (t.name || t.content));
        if (nm) tags.push(String(nm));
      });
    }
    if (Array.isArray(d.additional_tags)) {
      d.additional_tags.forEach((t) => {
        const nm = typeof t === "string" ? t : (t && (t.name || t.content));
        if (nm && !tags.includes(nm)) tags.push(String(nm));
      });
    }
    const genderMap = { 0: "女", 1: "男" };
    return {
      ...base,
      desc: String(d.desc || (d.user_desc_info && d.user_desc_info.desc) || ""),
      gender: genderMap[d.gender] || "",
      birthday: String(d.birthday || ""),
      fans: d.fans ?? 0,
      follows: d.follows ?? 0,
      liked: d.liked ?? 0,
      collected: d.collected ?? 0,
      notesCount: d.ndiscovery ?? (d.note_num_stat && d.note_num_stat.posted) ?? 0,
      boardsCount: d.nboards ?? 0,
      verifyContent: String(d.red_official_verify_content || d.red_official_full_name || ""),
      geoZone: String(d.account_geographic_zone || ""),
      holderCtry: String(d.account_holder_country || ""),
      registerTime: String(d.register_time_desc || ""),
      tags,
      interactions,
      _raw: d,
    };
  }

  function extractUrlParam(urlStr, key) {
    try {
      const u = new URL(urlStr, "https://edith.xiaohongshu.com");
      return u.searchParams.get(key) || "";
    } catch {
      return "";
    }
  }

  function extractSiblingTexts(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
    const pairs = [];
    const seen = new Set();
    const tryAdd = (k) => {
      if (seen.has(k) || !(k in obj)) return;
      const v = obj[k];
      if (v === null || v === undefined || v === "" || typeof v === "object") return;
      const s = String(v).trim();
      if (!s || /^https?:\/\//i.test(s) || s.length > 260) return;
      seen.add(k);
      pairs.push([k, s]);
    };
    TEXT_FIELD_PRIORITY.forEach(tryAdd);
    Object.keys(obj).forEach((k) => {
      if (pairs.length >= 6) return;
      tryAdd(k);
    });
    return pairs;
  }

  function extractGenericMediaNodes(root, ctx, maxItems) {
    const out = [];
    const seenUrls = new Set();
    const visited = new Set();

    function walk(val, path, parentObj, keyName, depth) {
      if (out.length >= maxItems || depth > 9 || val === null || val === undefined) return;
      if (typeof val === "string") {
        const u = safeHttpUrl(val);
        if (!u) return;
        const isImg = IMG_EXT_RE.test(u) || (isXhsMediaHost(u) && (u.includes("imageView2") || u.includes("/avatar/") || u.includes("/notes_pre_post/") || u.includes("/frame/") || MEDIA_KEY_HINT_RE.test(keyName || "")));
        const isVid = VID_EXT_RE.test(u);
        if (!isImg && !isVid) return;
        if (seenUrls.has(u)) return;
        seenUrls.add(u);
        const contextObj = parentObj && typeof parentObj === "object" ? parentObj : null;
        const siblingTexts = extractSiblingTexts(contextObj);
        const titlePair = siblingTexts.find(([k]) => /title|name|nick|label|word/i.test(k)) || siblingTexts[0];
        const media = isVid
          ? { kind: "video", url: u }
          : { kind: "image", img: normalizeImageObject({ url: u, fileid: contextObj && (contextObj.fileid || contextObj.trace_id) }, ctx) };
        if (media.kind === "image" && !media.img) return;
        out.push({
          kind: media.kind,
          img: media.img || null,
          videoUrl: media.url || "",
          rawUrl: u,
          path,
          keyName: keyName || "",
          title: titlePair ? titlePair[1] : (keyName || path),
          siblingTexts,
          parentObj: contextObj,
        });
        return;
      }
      if (typeof val !== "object") return;
      if (visited.has(val)) return;
      visited.add(val);
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length && out.length < maxItems; i++) {
          walk(val[i], `${path}[${i}]`, parentObj, keyName, depth + 1);
        }
      } else {
        const keys = Object.keys(val);
        for (let i = 0; i < keys.length && out.length < maxItems; i++) {
          const k = keys[i];
          walk(val[k], path ? `${path}.${k}` : k, val, k, depth + 1);
        }
      }
    }

    walk(root, "", null, "", 0);
    return out;
  }

  function findPrimaryObjectArray(root) {
    let best = null;
    function scan(val, path, depth) {
      if (depth > 4 || !val || typeof val !== "object") return;
      if (Array.isArray(val)) {
        const objs = val.filter((x) => x && typeof x === "object" && !Array.isArray(x));
        if (objs.length >= 2 && (!best || objs.length > best.items.length)) {
          const colFreq = new Map();
          objs.slice(0, 20).forEach((o) => {
            Object.keys(o).forEach((k) => {
              const v = o[k];
              if (v !== null && typeof v !== "object") {
                colFreq.set(k, (colFreq.get(k) || 0) + 1);
              }
            });
          });
          const cols = Array.from(colFreq.entries())
            .sort((a, b) => b[1] - a[1])
            .map(([k]) => k)
            .slice(0, 7);
          if (cols.length >= 2) {
            best = { path: path || "root", items: objs, columns: cols };
          }
        }
        return;
      }
      Object.keys(val).forEach((k) => scan(val[k], path ? `${path}.${k}` : k, depth + 1));
    }
    scan(root, "", 0);
    return best;
  }

  function computeJsonStats(obj) {
    let keys = 0;
    let arrays = 0;
    let objects = 0;
    const seen = new Set();
    function walk(v, d) {
      if (d > 8 || !v || typeof v !== "object" || seen.has(v)) return;
      seen.add(v);
      if (Array.isArray(v)) {
        arrays += 1;
        v.slice(0, 50).forEach((x) => walk(x, d + 1));
      } else {
        objects += 1;
        const ks = Object.keys(v);
        keys += ks.length;
        ks.slice(0, 80).forEach((k) => walk(v[k], d + 1));
      }
    }
    walk(obj, 0);
    return { keys, arrays, objects };
  }

  // ==========================================================================
  // Resilient Media Element Builder (Multi-tier Fallback onerror)
  // ==========================================================================
  function imgHtml(imgObj, opts) {
    const o = opts || {};
    const cls = o.cls || "";
    const alt = o.alt || "";
    const extraAttr = o.attr || "";
    if (!imgObj || !imgObj.primary) {
      return `<div class="vis-img-fallback ${esc(cls)}"><span>无图</span></div>`;
    }
    const fbJson = esc(JSON.stringify(imgObj.fallbacks || []));
    const bgStyle = imgObj.rgb ? ` style="background:${esc(imgObj.rgb)}22;"` : "";
    return `<img class="${esc(cls)}" src="${esc(imgObj.primary)}" alt="${esc(alt)}" referrerpolicy="no-referrer" loading="lazy" data-fallbacks="${fbJson}" data-fb-idx="0" data-orig-url="${esc(imgObj.originalUrl || imgObj.primary)}" onerror="window.XhsResponseVisualizer._onImgError(this)"${bgStyle} ${extraAttr} />`;
  }

  function _onImgError(imgEl) {
    if (!imgEl) return;
    let list = [];
    try {
      list = JSON.parse(imgEl.getAttribute("data-fallbacks") || "[]");
    } catch {}
    const idx = Number(imgEl.getAttribute("data-fb-idx") || "0");
    if (idx < list.length) {
      imgEl.setAttribute("data-fb-idx", String(idx + 1));
      imgEl.src = list[idx];
      return;
    }
    imgEl.onerror = null;
    imgEl.classList.add("vis-img-broken");
    imgEl.alt = "图片加载失败";
  }

  function renderRichText(text, enableTagSearch) {
    const raw = String(text || "");
    if (!raw) return '<span class="label-muted">（无正文内容）</span>';
    // Tokenize hashtags (#topic# or #topic[话题]# or #topic ) and @mentions safely
    const parts = raw.split(/(#[^#\s\n]{1,40}(?:\[话题\]#?|#)?|@[^\s@\n]{1,24})/g);
    return parts
      .map((part) => {
        if (!part) return "";
        if (part.startsWith("#")) {
          const clean = part.replace(/\[话题\]#?$/, "").replace(/^#+|#+$/g, "").trim();
          if (enableTagSearch && clean) {
            return `<button type="button" class="vis-hashtag" data-action="search-tag" data-tag="${esc(clean)}" title="点击搜索话题 #${esc(clean)}">#${esc(clean)}</button>`;
          }
          return `<span class="vis-hashtag-plain">${esc(part)}</span>`;
        }
        if (part.startsWith("@")) {
          return `<span class="vis-mention">${esc(part)}</span>`;
        }
        return esc(part).replace(/\r?\n/g, "<br/>");
      })
      .join("");
  }

  // ==========================================================================
  // Interactive Collapsible JSON Tree Renderer (with inline media thumbnails)
  // ==========================================================================
  function renderJsonTreeHtml(data, opts) {
    const o = opts || {};
    const search = String(o.search || "").trim().toLowerCase();
    const defaultExpandDepth = o.expandDepth !== undefined ? o.expandDepth : 2;
    const ctx = o.ctx || {};
    let nodeCounter = 0;
    const MAX_NODES = 2500;

    function highlightStr(str) {
      const e = esc(str);
      if (!search) return e;
      const idx = str.toLowerCase().indexOf(search);
      if (idx === -1) return e;
      const re = new RegExp(`(${search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "ig");
      return e.replace(re, '<mark class="jtree-mark">$1</mark>');
    }

    function nodeMatches(val, key, depth) {
      if (!search) return true;
      if (key && String(key).toLowerCase().includes(search)) return true;
      if (val === null || val === undefined) return String(val).includes(search);
      if (typeof val !== "object") return String(val).toLowerCase().includes(search);
      if (depth > 6) return false;
      if (Array.isArray(val)) return val.some((item) => nodeMatches(item, "", depth + 1));
      return Object.keys(val).some((k) => nodeMatches(val[k], k, depth + 1));
    }

    function renderNode(val, key, path, depth) {
      nodeCounter += 1;
      if (nodeCounter > MAX_NODES) {
        return nodeCounter === MAX_NODES + 1
          ? '<div class="jtree-row label-muted">… 节点数超过 2500，已折叠尾部（请使用搜索过滤或切换纯文本查看完整 JSON）</div>'
          : "";
      }
      const keyHtml = key !== null
        ? `<span class="jtree-key" title="点击复制路径 ${esc(path)}" data-copy-path="${esc(path)}">"${highlightStr(key)}"</span><span class="jtree-colon">: </span>`
        : "";

      if (val === null) {
        return `<div class="jtree-row">${keyHtml}<span class="jtree-null">null</span></div>`;
      }
      if (typeof val === "boolean") {
        return `<div class="jtree-row">${keyHtml}<span class="jtree-bool">${val ? "true" : "false"}</span></div>`;
      }
      if (typeof val === "number") {
        return `<div class="jtree-row">${keyHtml}<span class="jtree-num">${highlightStr(String(val))}</span></div>`;
      }
      if (typeof val === "string") {
        const u = safeHttpUrl(val);
        const isImg = u && (IMG_EXT_RE.test(u) || (isXhsMediaHost(u) && (u.includes("imageView2") || u.includes("/avatar/") || u.includes("/notes_pre_post/") || u.includes("/frame/") || MEDIA_KEY_HINT_RE.test(String(key || "")))));
        const disp = val.length > 180 ? val.slice(0, 180) + "…" : val;
        let mediaBadge = "";
        if (isImg) {
          const im = normalizeImageObject({ url: u }, ctx);
          if (im) {
            mediaBadge = `<button type="button" class="jtree-img-chip" data-action="preview-url" data-url="${esc(im.primary)}" data-orig="${esc(im.originalUrl)}" data-path="${esc(path)}" title="点击预览图片">${imgHtml(im, { cls: "jtree-mini-thumb", alt: key || "img" })}<span>预览</span></button>`;
          }
        }
        return `<div class="jtree-row">${keyHtml}<span class="jtree-str" title="${esc(val.slice(0, 400))}">"${highlightStr(disp)}"</span>${mediaBadge}</div>`;
      }
      if (Array.isArray(val)) {
        if (!val.length) return `<div class="jtree-row">${keyHtml}<span class="jtree-brace">[]</span></div>`;
        const open = search ? nodeMatches(val, key, depth) : depth < defaultExpandDepth;
        const inner = val
          .map((item, i) => {
            if (search && !nodeMatches(item, String(i), depth + 1) && !(key && String(key).toLowerCase().includes(search))) return "";
            return renderNode(item, String(i), `${path}[${i}]`, depth + 1);
          })
          .join("");
        return `<details class="jtree-branch"${open ? " open" : ""}>
          <summary class="jtree-summary">${keyHtml}<span class="jtree-brace">[</span><span class="jtree-meta">${val.length} 项</span><span class="jtree-brace">]</span></summary>
          <div class="jtree-children">${inner || '<div class="jtree-row label-muted">(无匹配子项)</div>'}</div>
        </details>`;
      }
      const keys = Object.keys(val);
      if (!keys.length) return `<div class="jtree-row">${keyHtml}<span class="jtree-brace">{}</span></div>`;
      const open = search ? nodeMatches(val, key, depth) : depth < defaultExpandDepth;
      const inner = keys
        .map((k) => {
          const childPath = path ? `${path}.${k}` : k;
          if (search && !nodeMatches(val[k], k, depth + 1) && !(key && String(key).toLowerCase().includes(search))) return "";
          return renderNode(val[k], k, childPath, depth + 1);
        })
        .join("");
      return `<details class="jtree-branch"${open ? " open" : ""}>
        <summary class="jtree-summary">${keyHtml}<span class="jtree-brace">{</span><span class="jtree-meta">${keys.length} 键</span><span class="jtree-brace">}</span></summary>
        <div class="jtree-children">${inner || '<div class="jtree-row label-muted">(无匹配键)</div>'}</div>
      </details>`;
    }

    return `<div class="jtree-root">${renderNode(data, null, "$", 0)}</div>`;
  }

  // ==========================================================================
  // Main Stateful Visualizer Controller
  // ==========================================================================
  const visState = {
    container: null,
    callbacks: {},
    model: null,
    meta: {},
    cacheHints: { notes: {}, users: {} },
    viewMode: "linkage", // linkage | grid | media | tree
    selectedIdx: 0,
    slideIdx: 0,
    playLive: false,
    streamIdx: 0,
    showNodeJson: false,
    filterText: "",
    filterType: "all", // all | normal | video | live
    lightbox: {
      open: false,
      items: [],
      index: 0,
      zoomed: false,
    },
  };

  function getUiState() {
    const rail = visState.container && visState.container.querySelector(".vis-rail");
    return {
      viewMode: visState.viewMode,
      selectedIdx: visState.selectedIdx,
      slideIdx: visState.slideIdx,
      playLive: visState.playLive,
      streamIdx: visState.streamIdx,
      showNodeJson: visState.showNodeJson,
      filterText: visState.filterText,
      filterType: visState.filterType,
      railScrollTop: rail ? rail.scrollTop : 0,
    };
  }

  function setCacheHints(hints) {
    visState.cacheHints = {
      notes: (hints && hints.notes && typeof hints.notes === "object") ? hints.notes : {},
      users: (hints && hints.users && typeof hints.users === "object") ? hints.users : {},
    };
    if (visState.container && visState.model && visState.model.kind !== "empty") {
      const rail = visState.container.querySelector(".vis-rail");
      const scrollTop = rail ? rail.scrollTop : 0;
      paint();
      const nextRail = visState.container.querySelector(".vis-rail");
      if (nextRail && scrollTop) nextRail.scrollTop = scrollTop;
    }
  }

  function noteCacheInfo(noteId) {
    if (!noteId || !visState.cacheHints || !visState.cacheHints.notes) return null;
    return visState.cacheHints.notes[String(noteId)] || null;
  }

  function userCacheInfo(userId) {
    if (!userId || !visState.cacheHints || !visState.cacheHints.users) return null;
    return visState.cacheHints.users[String(userId)] || null;
  }

  function formatAgeShort(sec) {
    const s = Math.max(0, Number(sec || 0));
    if (s < 60) return "刚刚";
    if (s < 3600) return `${Math.floor(s / 60)}分钟前`;
    if (s < 86400) return `${Math.floor(s / 3600)}小时前`;
    return `${Math.floor(s / 86400)}天前`;
  }

  function getFilteredNotes() {
    if (!visState.model || !Array.isArray(visState.model.notes)) return [];
    const q = visState.filterText.trim().toLowerCase();
    const ft = visState.filterType;
    return visState.model.notes.filter((n) => {
      if (ft === "normal" && n.isVideo) return false;
      if (ft === "video" && !n.isVideo) return false;
      if (ft === "live" && !n.hasLivePhoto) return false;
      if (q) {
        const hay = `${n.title} ${n.desc} ${n.user.nickname} ${n.id} ${n.category} ${n.tags.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function render(container, rawJson, meta, callbacks, initialUiState) {
    visState.container = container;
    visState.meta = meta || {};
    visState.callbacks = callbacks || {};
    visState.cacheHints = { notes: {}, users: {} };

    const model = analyzeResponse(rawJson, meta);
    visState.model = model;

    const st = initialUiState && typeof initialUiState === "object" ? initialUiState : null;
    if (st) {
      visState.viewMode = st.viewMode || (model.kind === "generic_visual" && !model.mediaNodes.length ? "tree" : "linkage");
      visState.selectedIdx = Number(st.selectedIdx || 0) || 0;
      visState.slideIdx = Number(st.slideIdx || 0) || 0;
      visState.playLive = Boolean(st.playLive);
      visState.streamIdx = Number(st.streamIdx || 0) || 0;
      visState.showNodeJson = Boolean(st.showNodeJson);
      visState.filterText = String(st.filterText || "");
      visState.filterType = String(st.filterType || "all");
    } else {
      visState.selectedIdx = 0;
      visState.slideIdx = 0;
      visState.playLive = false;
      visState.streamIdx = 0;
      visState.showNodeJson = false;
      visState.filterText = "";
      visState.filterType = "all";
      if (model.kind === "note_feed") visState.viewMode = "linkage";
      else if (model.kind === "note_detail") visState.viewMode = "linkage";
      else if (model.kind === "generic_visual") visState.viewMode = model.mediaNodes.length ? "linkage" : "tree";
      else visState.viewMode = "linkage";
    }

    paint();
    if (st && st.railScrollTop) {
      const rail = container && container.querySelector(".vis-rail");
      if (rail) rail.scrollTop = Number(st.railScrollTop) || 0;
    }
    return model;
  }

  function paint() {
    const el = visState.container;
    const m = visState.model;
    if (!el) return;
    if (!m || m.kind === "empty") {
      el.innerHTML = '<div class="vis-empty"><div class="vis-empty-icon">✦</div><div>发送接口请求或点击右上角「导入 JSON」后，这里会自动识别图文笔记、视频、评论、用户信息与媒体链接，支持图文联动可视化展示。</div></div>';
      return;
    }

    if (m.kind === "note_feed") paintNoteFeed(el, m);
    else if (m.kind === "note_detail") paintNoteDetail(el, m);
    else if (m.kind === "comment_list") paintCommentList(el, m);
    else if (m.kind === "user_profile") paintUserProfile(el, m);
    else if (m.kind === "user_list") paintUserList(el, m);
    else paintGenericVisual(el, m);

    bindContainerEvents(el);
  }

  // -------------------- 1. Note Feed (Homefeed / Search Notes) --------------------
  function paintNoteFeed(el, m) {
    const allNotes = m.notes || [];
    const filtered = getFilteredNotes();
    if (visState.selectedIdx >= filtered.length) visState.selectedIdx = 0;

    const photoCount = allNotes.filter((n) => !n.isVideo).length;
    const videoCount = allNotes.filter((n) => n.isVideo).length;
    const liveCount = allNotes.filter((n) => n.hasLivePhoto).length;
    const totalImages = allNotes.reduce((acc, n) => acc + n.images.length, 0);

    const relatedHtml = m.relatedQueries && m.relatedQueries.length
      ? `<div class="vis-related-bar">
          <span class="label-muted">相关热搜：</span>
          ${m.relatedQueries.map((kw) => `<button type="button" class="vis-tag-btn" data-action="search-tag" data-tag="${esc(kw)}">${esc(kw)}</button>`).join("")}
        </div>`
      : "";

    const toolbar = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-ok">${esc(m.badge)}</span>
          <span class="pill pill-muted">图文 ${photoCount}</span>
          ${videoCount ? `<span class="pill pill-info">视频 ${videoCount}</span>` : ""}
          ${liveCount ? `<span class="pill pill-warn">实况 ${liveCount}</span>` : ""}
          <span class="pill pill-muted">共 ${totalImages} 图</span>
          ${m.skipped ? `<span class="pill pill-muted" title="广告/热搜词等非笔记卡片">已折叠 ${m.skipped} 非笔记项</span>` : ""}
        </div>
        <div class="vis-toolbar-right">
          <div class="seg-group seg-group-neutral vis-mode-seg">
            <button type="button" class="seg-btn ${visState.viewMode === "linkage" ? "active" : ""}" data-vis-mode="linkage">图文联动</button>
            <button type="button" class="seg-btn ${visState.viewMode === "grid" ? "active" : ""}" data-vis-mode="grid">瀑布流</button>
            <button type="button" class="seg-btn ${visState.viewMode === "media" ? "active" : ""}" data-vis-mode="media">媒体墙 (${totalImages})</button>
          </div>
          <button type="button" class="btn btn-secondary btn-xs" data-action="next-page" title="自动推进分页参数并请求下一页">下一页 →</button>
        </div>
      </div>
      <div class="vis-filter-bar">
        <div class="search-box vis-search-box">
          <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input type="text" class="input" id="visFilterInput" placeholder="过滤当前响应的标题、正文、作者或笔记 ID…" value="${esc(visState.filterText)}" />
        </div>
        <div class="filter-chips">
          <button type="button" class="chip ${visState.filterType === "all" ? "active" : ""}" data-vis-filter="all">全部 (${allNotes.length})</button>
          <button type="button" class="chip ${visState.filterType === "normal" ? "active" : ""}" data-vis-filter="normal">图文 (${photoCount})</button>
          <button type="button" class="chip ${visState.filterType === "video" ? "active" : ""}" data-vis-filter="video">视频 (${videoCount})</button>
          ${liveCount ? `<button type="button" class="chip ${visState.filterType === "live" ? "active" : ""}" data-vis-filter="live">实况 (${liveCount})</button>` : ""}
        </div>
      </div>
      ${relatedHtml}
    `;

    let bodyHtml = "";
    if (!filtered.length) {
      bodyHtml = '<div class="empty-tip">当前筛选条件下无匹配笔记，可清空搜索词或切换类型筛选。</div>';
    } else if (visState.viewMode === "linkage") {
      const activeNote = filtered[visState.selectedIdx] || filtered[0];
      const railHtml = filtered
        .map((n, idx) => {
          const isAct = idx === visState.selectedIdx;
          const cInfo = noteCacheInfo(n.id);
          const badge = n.isVideo
            ? `<span class="vis-thumb-badge video">▶ ${esc(formatDuration(n.video && n.video.duration) || "视频")}</span>`
            : (n.images.length > 1 ? `<span class="vis-thumb-badge">${n.images.length}图</span>` : (n.hasLivePhoto ? '<span class="vis-thumb-badge live">LIVE</span>' : ""));
          const cacheDot = cInfo && (cInfo.has_detail || cInfo.has_comments)
            ? `<span class="vis-cache-dot" title="本地库已缓存${cInfo.has_detail ? "详情" : ""}${cInfo.has_detail && cInfo.has_comments ? "+" : ""}${cInfo.has_comments ? "评论" : ""}">⚡</span>`
            : "";
          return `
            <div class="vis-rail-item ${isAct ? "active" : ""}" data-select-note="${idx}" tabindex="0">
              <div class="vis-rail-thumb">
                ${imgHtml(n.cover, { cls: "vis-rail-img", alt: n.title })}
                ${cacheDot}
                ${badge}
              </div>
              <div class="vis-rail-info">
                <div class="vis-rail-title">${esc(n.title)}</div>
                ${n.desc ? `<div class="vis-rail-desc">${esc(n.desc.slice(0, 60))}</div>` : ""}
                <div class="vis-rail-foot">
                  <span class="vis-rail-author">${esc(n.user.nickname)}</span>
                  <span class="vis-rail-likes">♥ ${esc(formatCount(n.likes))}</span>
                </div>
              </div>
            </div>`;
        })
        .join("");
      bodyHtml = `
        <div class="vis-linkage-shell">
          <div class="vis-rail">${railHtml}</div>
          <div class="vis-stage">${renderNoteStageHtml(activeNote, filtered.length, visState.selectedIdx)}</div>
        </div>`;
    } else if (visState.viewMode === "grid") {
      bodyHtml = `<div class="vis-waterfall">${filtered.map((n, idx) => renderNoteCardHtml(n, idx)).join("")}</div>`;
    } else {
      bodyHtml = renderFeedMediaWallHtml(filtered);
    }

    el.innerHTML = toolbar + bodyHtml;
  }

  function renderNoteCardHtml(n, idx) {
    const cInfo = noteCacheInfo(n.id);
    const hasDetCache = Boolean(cInfo && cInfo.has_detail);
    const hasCmtCache = Boolean(cInfo && cInfo.has_comments);
    const coverBadge = n.isVideo
      ? `<span class="vis-card-badge video">▶ ${esc(formatDuration(n.video && n.video.duration) || "视频")}</span>`
      : (n.images.length > 1 ? `<span class="vis-card-badge">📷 ${n.images.length}</span>` : (n.hasLivePhoto ? '<span class="vis-card-badge live">LIVE</span>' : ""));
    const ratio = n.cover && n.cover.width && n.cover.height
      ? Math.max(0.65, Math.min(1.5, n.cover.height / n.cover.width))
      : 1.25;
    return `
      <article class="vis-note-card" data-open-note="${idx}">
        <div class="vis-note-cover" style="aspect-ratio: ${(1 / ratio).toFixed(3)};">
          ${imgHtml(n.cover, { cls: "vis-note-img", alt: n.title })}
          ${hasDetCache ? `<span class="vis-card-cached-tag" title="已持久化在本地 SQLite 数据库（${esc(formatAgeShort(cInfo.detail_age_s))}）">⚡ 已缓存详情</span>` : ""}
          ${coverBadge}
          ${n.category ? `<span class="vis-card-cat">${esc(n.category)}</span>` : ""}
        </div>
        <div class="vis-note-body">
          <div class="vis-note-title">${esc(n.title)}</div>
          ${n.desc ? `<div class="vis-note-snippet">${esc(n.desc.slice(0, 88))}</div>` : ""}
          <div class="vis-note-meta">
            <div class="vis-author-mini">
              ${n.user.avatar ? imgHtml(n.user.avatar, { cls: "vis-avatar-xs", alt: n.user.nickname }) : '<span class="vis-avatar-placeholder"></span>'}
              <span class="vis-author-name">${esc(n.user.nickname)}</span>
            </div>
            <span class="vis-stat-heart">♥ ${esc(formatCount(n.likes))}</span>
          </div>
          <div class="vis-card-actions">
            <button type="button" class="btn ${hasDetCache ? "btn-cached" : "btn-secondary"} btn-xs" data-action="call-detail" data-note-id="${esc(n.id)}" data-xsec="${esc(n.xsecToken)}" title="${hasDetCache ? "本地已缓存，点击秒开（不发网络请求）" : "请求图文详情"}">${hasDetCache ? "⚡ 详情" : "详情"}</button>
            <button type="button" class="btn ${hasCmtCache ? "btn-cached" : "btn-ghost"} btn-xs" data-action="call-comments" data-note-id="${esc(n.id)}">${hasCmtCache ? "⚡ " : ""}评论 (${esc(formatCount(n.comments))})</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="switch-linkage" data-note-idx="${idx}">联动</button>
          </div>
        </div>
      </article>`;
  }

  function renderNoteStageHtml(n, totalCount, curIdx) {
    if (!n) return '<div class="empty-tip">请选择一条笔记</div>';
    const imgs = n.images || [];
    if (visState.slideIdx >= imgs.length) visState.slideIdx = 0;
    const curImg = imgs[visState.slideIdx] || null;
    const hasVideo = Boolean(n.video && n.video.streams && n.video.streams.length);
    const activeStream = hasVideo ? (n.video.streams[visState.streamIdx] || n.video.streams[0]) : null;
    const showLiveVideo = Boolean(visState.playLive && curImg && curImg.livePhotoUrl);

    let mediaCanvasHtml = "";
    if (hasVideo && visState.slideIdx === 0 && activeStream) {
      const posterAttr = curImg && curImg.primary ? ` poster="${esc(curImg.primary)}"` : "";
      const proxyVideoUrl = buildMediaProxyUrl(activeStream.url, "", "raw", visState.meta);
      mediaCanvasHtml = `
        <div class="vis-media-box vis-video-box">
          <video class="vis-video-player" controls playsinline preload="metadata"${posterAttr} referrerpolicy="no-referrer">
            <source src="${esc(proxyVideoUrl)}" type="video/mp4" />
            <source src="${esc(activeStream.url)}" type="video/mp4" />
          </video>
        </div>
        <div class="vis-stream-bar">
          <span class="pill pill-info">视频流 · ${esc(formatDuration(n.video.duration) || "?")} · ${esc(activeStream.width)}×${esc(activeStream.height)}</span>
          ${n.video.streams.slice(0, 5).map((st, si) => `
            <button type="button" class="chip ${si === visState.streamIdx ? "active" : ""}" data-select-stream="${si}">${esc(st.quality)} · ${esc(st.codec)}</button>
          `).join("")}
          <a class="btn btn-ghost btn-xs" href="${esc(activeStream.url)}" target="_blank" rel="noopener noreferrer">新窗口播放 ↗</a>
        </div>`;
    } else if (showLiveVideo) {
      mediaCanvasHtml = `
        <div class="vis-media-box vis-video-box">
          <video class="vis-video-player" controls autoplay loop playsinline referrerpolicy="no-referrer">
            <source src="${esc(buildMediaProxyUrl(curImg.livePhotoUrl, "", "raw", visState.meta))}" type="video/mp4" />
            <source src="${esc(curImg.livePhotoUrl)}" type="video/mp4" />
          </video>
        </div>`;
    } else {
      mediaCanvasHtml = `
        <div class="vis-media-box">
          ${imgHtml(curImg, { cls: "vis-stage-img", alt: n.title, attr: 'data-action="open-stage-lightbox"' })}
          ${imgs.length > 1 ? `
            <button type="button" class="vis-nav-arrow prev" data-slide-delta="-1" aria-label="上一张">‹</button>
            <button type="button" class="vis-nav-arrow next" data-slide-delta="1" aria-label="下一张">›</button>
            <span class="vis-slide-counter">${visState.slideIdx + 1} / ${imgs.length}</span>
          ` : ""}
          ${curImg && curImg.livePhotoUrl ? `<button type="button" class="vis-live-pill" data-action="toggle-live">▶ 播放实况 LIVE</button>` : ""}
          <button type="button" class="vis-zoom-pill" data-action="open-stage-lightbox" title="全屏大图 + 图文检视">⤢ 全屏</button>
        </div>`;
    }

    const filmstripHtml = imgs.length > 1
      ? `<div class="vis-filmstrip">
          ${imgs.map((im, si) => `
            <button type="button" class="vis-film-item ${si === visState.slideIdx ? "active" : ""}" data-select-slide="${si}" title="第 ${si + 1} 张 (${im.width}×${im.height})">
              ${imgHtml(im, { cls: "vis-film-img", alt: `图 ${si + 1}` })}
              ${im.livePhotoUrl ? '<span class="vis-film-live">LIVE</span>' : ""}
            </button>
          `).join("")}
        </div>`
      : "";

    const imgMetaHtml = curImg
      ? `<div class="vis-img-meta-strip">
          ${curImg.width && curImg.height ? `<span class="pill pill-muted">${curImg.width}×${curImg.height}</span>` : ""}
          ${curImg.rgb ? `<span class="pill pill-muted"><span class="vis-swatch" style="background:${esc(curImg.rgb)}"></span>${esc(curImg.rgb)}</span>` : ""}
          ${showLiveVideo ? '<button type="button" class="btn btn-secondary btn-xs" data-action="toggle-live">切回静图</button>' : ""}
          <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(curImg.originalUrl || curImg.primary)}">复制图链</button>
          ${curImg.fileid ? `<button type="button" class="btn btn-ghost btn-xs mono" data-action="copy-text" data-copy="${esc(curImg.fileid)}" title="${esc(curImg.fileid)}">fileid</button>` : ""}
        </div>`
      : "";

    const tagsHtml = n.tags && n.tags.length
      ? `<div class="vis-tags-row">${n.tags.map((t) => `<button type="button" class="vis-tag-btn" data-action="search-tag" data-tag="${esc(t)}">#${esc(t)}</button>`).join("")}</div>`
      : "";

    const nodeJsonHtml = visState.showNodeJson
      ? `<div class="vis-inline-json">
          <div class="vis-inline-json-head">
            <span class="mono label-muted">${esc(n.jsonPath)}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-action="copy-node-json">复制节点 JSON</button>
          </div>
          <pre class="code-box small">${esc(JSON.stringify(n._raw, null, 2))}</pre>
        </div>`
      : "";

    return `
      <div class="vis-stage-grid">
        <div class="vis-stage-media">
          ${mediaCanvasHtml}
          ${filmstripHtml}
          ${imgMetaHtml}
        </div>
        <div class="vis-stage-content">
          <div class="vis-stage-author">
            <div class="vis-author-left">
              ${n.user.avatar ? imgHtml(n.user.avatar, { cls: "vis-avatar-sm", alt: n.user.nickname }) : '<span class="vis-avatar-placeholder sm"></span>'}
              <div class="vis-author-text">
                <div class="vis-author-title">
                  <span class="vis-author-nick">${esc(n.user.nickname)}</span>
                  ${n.user.verified ? '<span class="pill pill-info">认证</span>' : ""}
                  ${n.ipLocation ? `<span class="label-muted">· ${esc(n.ipLocation)}</span>` : ""}
                </div>
                <div class="vis-author-uid label-muted mono" title="${esc((n.user.redId ? "小红书号: " + n.user.redId + " · " : "") + "uid: " + (n.user.id || "-"))}">
                  ${n.user.redId ? `小红书号: ${esc(n.user.redId)} · ` : ""}uid: ${esc(n.user.id || "-")}
                </div>
              </div>
            </div>
            ${n.user.id ? `<button type="button" class="btn btn-ghost btn-xs" data-action="call-user" data-user-id="${esc(n.user.id)}">查作者</button>` : ""}
          </div>

          <h4 class="vis-stage-title">${esc(n.title)}</h4>
          <div class="vis-stage-desc">${renderRichText(n.desc, true)}</div>
          ${tagsHtml}

          <div class="vis-metrics-row">
            <span class="vis-metric">♥ <strong>${esc(formatCount(n.likes))}</strong> 点赞</span>
            <span class="vis-metric">★ <strong>${esc(formatCount(n.collects))}</strong> 收藏</span>
            <span class="vis-metric">💬 <strong>${esc(formatCount(n.comments))}</strong> 评论</span>
            <span class="vis-metric">↗ <strong>${esc(formatCount(n.shares))}</strong> 分享</span>
            ${n.timestamp ? `<span class="vis-metric label-muted">🕒 ${esc(formatTime(n.timestamp))}</span>` : ""}
          </div>

          <div class="vis-meta-pills">
            ${n.id ? `<button type="button" class="pill pill-muted mono vis-copy-pill" data-action="copy-text" data-copy="${esc(n.id)}" title="点击复制 note_id">note_id: ${esc(n.id)}</button>` : ""}
            ${n.category ? `<span class="pill pill-info" title="${esc(n.category)}">${esc(n.category)}</span>` : ""}
            ${n.cornerTags.map((ct) => `<span class="pill pill-warn" title="${esc(ct)}">${esc(ct)}</span>`).join("")}
            ${totalCount > 1 ? `<span class="pill pill-muted">第 ${curIdx + 1} / ${totalCount} 条</span>` : ""}
          </div>

          <div class="vis-chain-bar">
            ${(() => {
              const cInfo = noteCacheInfo(n.id);
              const uInfo = userCacheInfo(n.user.id);
              const hasDet = Boolean(cInfo && cInfo.has_detail);
              const hasCmt = Boolean(cInfo && cInfo.has_comments);
              const hasUsr = Boolean(uInfo);
              const parts = [];
              if (n.id) {
                parts.push(`<div class="vis-btn-split">
                  <button type="button" class="btn ${hasDet ? "btn-cached" : "btn-primary"} btn-xs" data-action="call-detail" data-note-id="${esc(n.id)}" data-xsec="${esc(n.xsecToken)}" title="${hasDet ? "本地 SQLite 已缓存（" + esc(formatAgeShort(cInfo.detail_age_s)) + "），点击秒开" : "拉取图文详情"}">${hasDet ? "⚡ 查详情 (已缓存)" : "查图文详情 (imagefeed)"}</button>
                  ${hasDet ? `<button type="button" class="btn btn-ghost btn-xs vis-btn-refresh-icon" data-action="call-detail" data-note-id="${esc(n.id)}" data-xsec="${esc(n.xsecToken)}" data-force="1" title="忽略本地缓存，重新请求最新详情">↻</button>` : ""}
                </div>`);
                parts.push(`<div class="vis-btn-split">
                  <button type="button" class="btn ${hasCmt ? "btn-cached" : "btn-secondary"} btn-xs" data-action="call-comments" data-note-id="${esc(n.id)}" title="${hasCmt ? "本地已缓存评论（" + esc(formatAgeShort(cInfo.comments_age_s)) + "），点击秒开" : "拉取评论列表"}">${hasCmt ? "⚡ 查评论 (已缓存)" : "查评论列表"}</button>
                  ${hasCmt ? `<button type="button" class="btn btn-ghost btn-xs vis-btn-refresh-icon" data-action="call-comments" data-note-id="${esc(n.id)}" data-force="1" title="忽略本地缓存，重新请求最新评论">↻</button>` : ""}
                </div>`);
              }
              if (n.user.id) {
                parts.push(`<div class="vis-btn-split">
                  <button type="button" class="btn ${hasUsr ? "btn-cached" : "btn-secondary"} btn-xs" data-action="call-user" data-user-id="${esc(n.user.id)}" title="${hasUsr ? "本地已缓存作者资料（" + esc(formatAgeShort(uInfo.age_s)) + "）" : "查询作者资料"}">${hasUsr ? "⚡ 查作者 (已缓存)" : "查作者资料"}</button>
                  ${hasUsr ? `<button type="button" class="btn btn-ghost btn-xs vis-btn-refresh-icon" data-action="call-user" data-user-id="${esc(n.user.id)}" data-force="1" title="重新请求最新作者资料">↻</button>` : ""}
                </div>`);
              }
              parts.push(`<button type="button" class="btn btn-ghost btn-xs" data-action="toggle-node-json">${visState.showNodeJson ? "收起节点 JSON" : "查看节点 JSON"}</button>`);
              if (n.id) parts.push(`<button type="button" class="btn btn-ghost btn-xs" data-action="locate-json" data-query="${esc(n.id)}">定位到 JSON</button>`);
              return parts.join("");
            })()}
          </div>
          ${nodeJsonHtml}
        </div>
      </div>`;
  }

  function renderFeedMediaWallHtml(notes) {
    const tiles = [];
    notes.forEach((n, ni) => {
      n.images.forEach((im, si) => {
        tiles.push({ noteIdx: ni, slideIdx: si, note: n, img: im });
      });
    });
    if (!tiles.length) return '<div class="empty-tip">当前响应中未检测到图片资源</div>';
    return `
      <div class="vis-media-wall">
        ${tiles.map((t, ti) => `
          <div class="vis-media-tile" data-open-wall="${ti}" data-note-idx="${t.noteIdx}" data-slide-idx="${t.slideIdx}">
            <div class="vis-media-tile-imgwrap">
              ${imgHtml(t.img, { cls: "vis-media-tile-img", alt: t.note.title })}
              ${t.note.isVideo && t.slideIdx === 0 ? '<span class="vis-thumb-badge video">▶ 视频</span>' : ""}
              ${t.img.livePhotoUrl ? '<span class="vis-thumb-badge live">LIVE</span>' : ""}
              <span class="vis-tile-idx">#${t.noteIdx + 1}-${t.slideIdx + 1}</span>
            </div>
            <div class="vis-media-tile-cap">
              <div class="vis-media-tile-title">${esc(t.note.title)}</div>
              <div class="vis-media-tile-sub">${esc(t.note.user.nickname)} · ♥ ${esc(formatCount(t.note.likes))}</div>
            </div>
          </div>
        `).join("")}
      </div>`;
  }

  // -------------------- 2. Note Detail (ImageFeed / DetailFeed) --------------------
  function paintNoteDetail(el, m) {
    const notes = m.notes || [];
    if (visState.selectedIdx >= notes.length) visState.selectedIdx = 0;
    const activeNote = notes[visState.selectedIdx] || notes[0];
    const totalImgs = notes.reduce((a, n) => a + n.images.length, 0);

    const switcher = notes.length > 1
      ? `<div class="vis-detail-switcher">
          ${notes.map((n, idx) => `
            <button type="button" class="vis-detail-pill ${idx === visState.selectedIdx ? "active" : ""}" data-select-note="${idx}">
              ${imgHtml(n.cover, { cls: "vis-detail-pill-img", alt: n.title })}
              <span>${esc(n.title.slice(0, 18))} (${n.images.length}图)</span>
            </button>
          `).join("")}
        </div>`
      : "";

    const toolbar = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-ok">${esc(m.badge)}</span>
          <span class="pill pill-info">共 ${totalImgs} 张图</span>
          ${activeNote.hasLivePhoto ? '<span class="pill pill-warn">含实况 LIVE</span>' : ""}
          ${activeNote.isVideo ? '<span class="pill pill-info">含视频流</span>' : ""}
        </div>
        <div class="vis-toolbar-right">
          <div class="seg-group seg-group-neutral vis-mode-seg">
            <button type="button" class="seg-btn ${visState.viewMode !== "media" ? "active" : ""}" data-vis-mode="linkage">图文联动</button>
            <button type="button" class="seg-btn ${visState.viewMode === "media" ? "active" : ""}" data-vis-mode="media">全图一览 (${activeNote.images.length})</button>
          </div>
        </div>
      </div>
      ${switcher}`;

    let bodyHtml = "";
    if (visState.viewMode === "media") {
      bodyHtml = `
        <div class="vis-media-wall">
          ${activeNote.images.map((im, si) => `
            <div class="vis-media-tile" data-select-slide-open="${si}">
              <div class="vis-media-tile-imgwrap">
                ${imgHtml(im, { cls: "vis-media-tile-img", alt: `图 ${si + 1}` })}
                <span class="vis-tile-idx">${si + 1} / ${activeNote.images.length}</span>
                ${im.livePhotoUrl ? '<span class="vis-thumb-badge live">LIVE</span>' : ""}
              </div>
              <div class="vis-media-tile-cap">
                <div class="vis-media-tile-title">${im.width && im.height ? `${im.width} × ${im.height}` : `图片 #${si + 1}`}</div>
                <div class="vis-media-tile-sub mono">${esc(im.fileid ? im.fileid.slice(-22) : "点击全屏检视")}</div>
              </div>
            </div>
          `).join("")}
        </div>`;
    } else {
      bodyHtml = `<div class="vis-stage vis-stage-standalone">${renderNoteStageHtml(activeNote, notes.length, visState.selectedIdx)}</div>`;
    }

    el.innerHTML = toolbar + bodyHtml;
  }

  // -------------------- 3. Comment List / Sub-comments --------------------
  function paintCommentList(el, m) {
    const q = visState.filterText.trim().toLowerCase();
    const list = (m.comments || []).filter((c) => {
      if (!q) return true;
      return `${c.content} ${c.user.nickname} ${c.ipLocation} ${c.id}`.toLowerCase().includes(q);
    });
    const picCount = (m.comments || []).reduce((acc, c) => acc + c.pictures.length, 0);

    const toolbar = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-ok">${esc(m.badge)}</span>
          <span class="pill pill-muted">总计约 ${esc(formatCount(m.totalCount))} 条</span>
          ${picCount ? `<span class="pill pill-info">含 ${picCount} 张评论图</span>` : ""}
          ${m.cursor ? `<span class="pill pill-muted mono" title="翻页游标 cursor">cursor: ${esc(m.cursor.slice(0, 16))}…</span>` : ""}
          <span class="pill ${m.hasMore ? "pill-ok" : "pill-muted"}">${m.hasMore ? "有下一页" : "已到底"}</span>
        </div>
        <div class="vis-toolbar-right">
          ${m.hasMore && m.cursor ? `<button type="button" class="btn btn-primary btn-xs" data-action="next-cursor" data-cursor="${esc(m.cursor)}">加载下一页 (填 cursor) →</button>` : ""}
        </div>
      </div>
      <div class="vis-filter-bar">
        <div class="search-box vis-search-box">
          <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input type="text" class="input" id="visFilterInput" placeholder="过滤评论正文、评论者、IP 属地…" value="${esc(visState.filterText)}" />
        </div>
      </div>`;

    const itemsHtml = list.length
      ? `<div class="vis-comments-list">${list.map((c, idx) => renderCommentCardHtml(c, m.noteId, idx)).join("")}</div>`
      : '<div class="empty-tip">暂无匹配评论</div>';

    el.innerHTML = toolbar + itemsHtml;
  }

  function renderCommentCardHtml(c, fallbackNoteId, idx) {
    const nid = c.noteId || fallbackNoteId || "";
    const picsHtml = c.pictures.length
      ? `<div class="vis-cmt-pics">
          ${c.pictures.map((p, pi) => `
            <button type="button" class="vis-cmt-pic-btn" data-action="preview-comment-pic" data-cmt-idx="${idx}" data-pic-idx="${pi}">
              ${imgHtml(p, { cls: "vis-cmt-pic", alt: "评论配图" })}
            </button>
          `).join("")}
        </div>`
      : "";
    const subsHtml = c.subComments.length
      ? `<div class="vis-subcomments">
          ${c.subComments.map((sc) => `
            <div class="vis-subcmt-row">
              ${sc.user.avatar ? imgHtml(sc.user.avatar, { cls: "vis-avatar-xs", alt: sc.user.nickname }) : '<span class="vis-avatar-placeholder"></span>'}
              <div class="vis-subcmt-body">
                <div class="vis-cmt-head">
                  <strong>${esc(sc.user.nickname)}</strong>
                  ${sc.targetComment && sc.targetComment.nickname ? `<span class="label-muted">回复 @${esc(sc.targetComment.nickname)}</span>` : ""}
                  ${sc.ipLocation ? `<span class="label-muted">· ${esc(sc.ipLocation)}</span>` : ""}
                  <span class="label-muted">♥ ${esc(formatCount(sc.likeCount))}</span>
                </div>
                <div class="vis-cmt-text">${renderRichText(sc.content, false)}</div>
              </div>
            </div>
          `).join("")}
        </div>`
      : "";

    return `
      <div class="vis-cmt-card">
        <div class="vis-cmt-avatar">
          ${c.user.avatar ? imgHtml(c.user.avatar, { cls: "vis-avatar-sm", alt: c.user.nickname }) : '<span class="vis-avatar-placeholder sm"></span>'}
        </div>
        <div class="vis-cmt-main">
          <div class="vis-cmt-head">
            <strong>${esc(c.user.nickname)}</strong>
            ${c.showTags.map((t) => `<span class="pill pill-info">${esc(t)}</span>`).join("")}
            ${c.ipLocation ? `<span class="label-muted">· ${esc(c.ipLocation)}</span>` : ""}
            ${c.time ? `<span class="label-muted">· ${esc(formatTime(c.time))}</span>` : ""}
            <span class="vis-stat-heart" style="margin-left:auto;">♥ ${esc(formatCount(c.likeCount))}</span>
          </div>
          ${c.targetComment && c.targetComment.nickname ? `<div class="vis-cmt-reply-quote">回复 @${esc(c.targetComment.nickname)}：${esc(c.targetComment.content.slice(0, 60))}</div>` : ""}
          <div class="vis-cmt-text">${renderRichText(c.content, true)}</div>
          ${picsHtml}
          <div class="vis-cmt-actions">
            ${nid && c.id && c.subCommentCount > 0 ? `<button type="button" class="btn btn-secondary btn-xs" data-action="call-subcomments" data-note-id="${esc(nid)}" data-comment-id="${esc(c.id)}">展开二级评论 (${c.subCommentCount})</button>` : ""}
            ${c.user.id ? `<button type="button" class="btn btn-ghost btn-xs" data-action="call-user" data-user-id="${esc(c.user.id)}">查用户</button>` : ""}
            <button type="button" class="btn btn-ghost btn-xs" data-action="locate-json" data-query="${esc(c.id)}">定位 JSON</button>
          </div>
          ${subsHtml}
        </div>
      </div>`;
  }

  // -------------------- 4. User Profile (user/me, user/info) --------------------
  function paintUserProfile(el, m) {
    const p = m.profile;
    el.innerHTML = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-ok">${esc(m.badge)}</span>
          ${p.geoZone ? `<span class="pill pill-info">区域: ${esc(p.geoZone)}${p.holderCtry ? "/" + esc(p.holderCtry) : ""}</span>` : ""}
          ${p.ipLocation ? `<span class="pill pill-muted">IP 属地: ${esc(p.ipLocation)}</span>` : ""}
        </div>
        <div class="vis-toolbar-right">
          ${p.id ? `<button type="button" class="btn btn-secondary btn-xs" data-action="copy-text" data-copy="${esc(p.id)}">复制 user_id</button>` : ""}
          ${p.redId ? `<button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(p.redId)}">复制小红书号</button>` : ""}
        </div>
      </div>
      <div class="vis-profile-hero">
        <div class="vis-profile-avatar-wrap" data-action="preview-profile-avatar">
          ${p.avatar ? imgHtml(p.avatar, { cls: "vis-profile-avatar", alt: p.nickname }) : '<div class="vis-avatar-placeholder lg"></div>'}
        </div>
        <div class="vis-profile-info">
          <div class="vis-profile-name-row">
            <h4>${esc(p.nickname)}</h4>
            ${p.gender ? `<span class="pill pill-muted">${esc(p.gender)}</span>` : ""}
            ${p.verified ? '<span class="pill pill-info">官方认证</span>' : ""}
            ${p.verifyContent ? `<span class="pill pill-ok">${esc(p.verifyContent)}</span>` : ""}
          </div>
          <div class="vis-profile-ids mono">
            ${p.redId ? `<span>小红书号：${esc(p.redId)}</span>` : ""}
            ${p.id ? `<span>UID：${esc(p.id)}</span>` : ""}
            ${p.registerTime ? `<span>${esc(p.registerTime)}</span>` : ""}
          </div>
          <div class="vis-profile-desc">${renderRichText(p.desc || "暂无个人简介", false)}</div>
          ${p.tags.length ? `<div class="vis-tags-row">${p.tags.map((t) => `<span class="pill pill-muted">${esc(t)}</span>`).join("")}</div>` : ""}
          <div class="vis-profile-stats">
            <div class="vis-pstat"><strong>${esc(formatCount(p.follows))}</strong><span>关注</span></div>
            <div class="vis-pstat"><strong>${esc(formatCount(p.fans))}</strong><span>粉丝</span></div>
            <div class="vis-pstat"><strong>${esc(formatCount(Number(p.liked || 0) + Number(p.collected || 0)))}</strong><span>获赞与收藏</span></div>
            <div class="vis-pstat"><strong>${esc(formatCount(p.notesCount))}</strong><span>笔记</span></div>
          </div>
        </div>
      </div>`;
  }

  // -------------------- 5. User List (search/user) --------------------
  function paintUserList(el, m) {
    const q = visState.filterText.trim().toLowerCase();
    const list = (m.users || []).filter((u) => {
      if (!q) return true;
      return `${u.nickname} ${u.redId} ${u.id} ${u.desc}`.toLowerCase().includes(q);
    });
    const toolbar = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-ok">${esc(m.badge)}</span>
        </div>
        <div class="vis-toolbar-right">
          <button type="button" class="btn btn-secondary btn-xs" data-action="next-page">下一页 →</button>
        </div>
      </div>
      <div class="vis-filter-bar">
        <div class="search-box vis-search-box">
          <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input type="text" class="input" id="visFilterInput" placeholder="过滤用户昵称、小红书号、简介…" value="${esc(visState.filterText)}" />
        </div>
      </div>`;
    const grid = list.length
      ? `<div class="vis-user-grid">
          ${list.map((u) => `
            <div class="vis-user-card">
              <div class="vis-user-top">
                ${u.avatar ? imgHtml(u.avatar, { cls: "vis-avatar-md", alt: u.nickname }) : '<span class="vis-avatar-placeholder md"></span>'}
                <div class="vis-user-meta">
                  <div class="vis-author-title">
                    <strong>${esc(u.nickname)}</strong>
                    ${u.verified ? '<span class="pill pill-info">认证</span>' : ""}
                  </div>
                  <div class="label-muted mono" style="font-size:11px;">${u.redId ? `小红书号: ${esc(u.redId)}` : (u.id ? `UID: ${esc(u.id)}` : "")}</div>
                  <div class="vis-user-counts">
                    ${u.fans !== "" ? `<span>粉丝 ${esc(formatCount(u.fans))}</span>` : ""}
                    ${u.notesCount !== "" ? `<span>笔记 ${esc(formatCount(u.notesCount))}</span>` : ""}
                    ${u.likes !== "" ? `<span>获赞 ${esc(formatCount(u.likes))}</span>` : ""}
                  </div>
                </div>
              </div>
              ${u.desc ? `<div class="vis-user-desc">${esc(u.desc)}</div>` : ""}
              ${u.previews.length ? `<div class="vis-user-previews">${u.previews.map((im) => imgHtml(im, { cls: "vis-user-prev-img", alt: "预览" })).join("")}</div>` : ""}
              <div class="vis-card-actions">
                ${u.id ? `<button type="button" class="btn btn-primary btn-xs" data-action="call-user" data-user-id="${esc(u.id)}">查用户资料</button>` : ""}
                <button type="button" class="btn btn-ghost btn-xs" data-action="locate-json" data-query="${esc(u.id || u.nickname)}">定位 JSON</button>
              </div>
            </div>
          `).join("")}
        </div>`
      : '<div class="empty-tip">暂无匹配用户</div>';
    el.innerHTML = toolbar + grid;
  }

  // -------------------- 6. Generic Smart Media-Context & Structured Visualizer --------------------
  function paintGenericVisual(el, m) {
    const media = m.mediaNodes || [];
    const arr = m.primaryArray;
    if (visState.selectedIdx >= media.length) visState.selectedIdx = 0;

    const toolbar = `
      <div class="vis-toolbar">
        <div class="vis-toolbar-left">
          <span class="pill pill-info">${esc(m.badge)}</span>
          ${m.code !== undefined ? `<span class="pill ${m.code === 0 ? "pill-ok" : "pill-warn"}">code: ${esc(m.code)}</span>` : ""}
          ${m.msg ? `<span class="pill pill-muted">${esc(m.msg)}</span>` : ""}
          <span class="pill pill-muted">对象 ${m.stats.objects} · 数组 ${m.stats.arrays} · 键 ${m.stats.keys}</span>
        </div>
        <div class="vis-toolbar-right">
          <div class="seg-group seg-group-neutral vis-mode-seg">
            ${media.length ? `<button type="button" class="seg-btn ${visState.viewMode === "linkage" ? "active" : ""}" data-vis-mode="linkage">图文联动 (${media.length})</button>` : ""}
            ${arr ? `<button type="button" class="seg-btn ${visState.viewMode === "table" ? "active" : ""}" data-vis-mode="table">结构表 (${arr.items.length})</button>` : ""}
            <button type="button" class="seg-btn ${visState.viewMode === "tree" ? "active" : ""}" data-vis-mode="tree">交互树</button>
          </div>
        </div>
      </div>`;

    let bodyHtml = "";
    if (visState.viewMode === "linkage" && media.length) {
      const cur = media[visState.selectedIdx] || media[0];
      const rail = media.map((nd, idx) => `
        <div class="vis-rail-item ${idx === visState.selectedIdx ? "active" : ""}" data-select-generic="${idx}">
          <div class="vis-rail-thumb">
            ${nd.kind === "video"
              ? '<div class="vis-img-fallback"><span>▶ MP4</span></div>'
              : imgHtml(nd.img, { cls: "vis-rail-img", alt: nd.title })}
          </div>
          <div class="vis-rail-info">
            <div class="vis-rail-title">${esc(nd.title)}</div>
            <div class="vis-rail-desc mono">${esc(nd.path)}</div>
          </div>
        </div>`).join("");

      const stageMedia = cur.kind === "video"
        ? `<div class="vis-media-box vis-video-box"><video class="vis-video-player" controls playsinline referrerpolicy="no-referrer"><source src="${esc(cur.videoUrl)}" type="video/mp4" /></video></div>`
        : `<div class="vis-media-box">${imgHtml(cur.img, { cls: "vis-stage-img", alt: cur.title, attr: 'data-action="open-generic-lightbox"' })}<button type="button" class="vis-zoom-pill" data-action="open-generic-lightbox">⤢ 全屏</button></div>`;

      const kvRows = cur.siblingTexts.length
        ? cur.siblingTexts.map(([k, v]) => `<div class="kv-item"><span class="kv-k mono">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`).join("")
        : '<div class="empty-tip">同级对象无额外文本字段</div>';

      bodyHtml = `
        <div class="vis-linkage-shell">
          <div class="vis-rail">${rail}</div>
          <div class="vis-stage">
            <div class="vis-stage-grid">
              <div class="vis-stage-media">
                ${stageMedia}
                <div class="vis-img-meta-strip">
                  <span class="pill pill-muted mono">${esc(cur.path)}</span>
                  <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(cur.rawUrl)}">复制 URL</button>
                </div>
              </div>
              <div class="vis-stage-content">
                <h4 class="vis-stage-title">${esc(cur.title)}</h4>
                <div class="sub-head" style="margin-bottom:8px;">关联同级字段（图文上下文）</div>
                <div class="kv-list">${kvRows}</div>
                <div class="sub-head" style="margin:12px 0 6px;">所在 JSON 节点</div>
                <pre class="code-box small">${esc(JSON.stringify(cur.parentObj || cur.rawUrl, null, 2).slice(0, 4000))}</pre>
              </div>
            </div>
          </div>
        </div>`;
    } else if (visState.viewMode === "table" && arr) {
      bodyHtml = `
        <div class="hint-line" style="margin:0 0 8px;">自动识别主数组 <code class="mono">${esc(arr.path)}</code>（展示前 60 行）</div>
        <div class="table-wrap vis-data-table-wrap">
          <table class="tbl">
            <thead><tr>${arr.columns.map((c) => `<th class="mono">${esc(c)}</th>`).join("")}</tr></thead>
            <tbody>
              ${arr.items.slice(0, 60).map((row) => `
                <tr>${arr.columns.map((c) => {
                  const val = row[c];
                  const s = val === null || val === undefined ? "" : String(val);
                  return `<td title="${esc(s)}">${esc(s.length > 64 ? s.slice(0, 64) + "…" : s)}</td>`;
                }).join("")}</tr>
              `).join("")}
            </tbody>
          </table>
        </div>`;
    } else {
      bodyHtml = `
        <div class="vis-filter-bar">
          <div class="search-box vis-search-box">
            <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input type="text" class="input" id="visFilterInput" placeholder="搜索交互树键名或值…" value="${esc(visState.filterText)}" />
          </div>
          <div class="btn-row">
            <button type="button" class="btn btn-ghost btn-xs" data-tree-expand="1">全部展开</button>
            <button type="button" class="btn btn-ghost btn-xs" data-tree-expand="0">全部折叠</button>
          </div>
        </div>
        <div class="jtree-wrap">${renderJsonTreeHtml(m.json, { search: visState.filterText, expandDepth: 2, ctx: visState.meta })}</div>`;
    }

    el.innerHTML = toolbar + bodyHtml;
  }

  // ==========================================================================
  // Fullscreen Image-Text Lightbox Modal
  // ==========================================================================
  function ensureLightboxModal() {
    let modal = document.getElementById("visLightboxModal");
    if (modal) return modal;
    modal = document.createElement("div");
    modal.id = "visLightboxModal";
    modal.className = "modal vis-lightbox-modal hidden";
    modal.innerHTML = `
      <div class="vis-lightbox-card">
        <div class="vis-lightbox-media" id="visLbMedia"></div>
        <div class="vis-lightbox-side">
          <div class="vis-lightbox-head">
            <span class="pill pill-info" id="visLbCounter">1 / 1</span>
            <div class="btn-row">
              <button type="button" class="btn btn-ghost btn-xs" id="visLbZoom">缩放</button>
              <button type="button" class="btn btn-ghost btn-xs" id="visLbClose">关闭 (Esc)</button>
            </div>
          </div>
          <div class="vis-lightbox-body" id="visLbBody"></div>
        </div>
      </div>`;
    document.body.appendChild(modal);
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeLightbox();
    });
    modal.querySelector("#visLbClose").addEventListener("click", closeLightbox);
    modal.querySelector("#visLbZoom").addEventListener("click", () => {
      visState.lightbox.zoomed = !visState.lightbox.zoomed;
      renderLightboxSlide();
    });
    return modal;
  }

  function openLightbox(items, startIndex) {
    if (!items || !items.length) return;
    visState.lightbox.open = true;
    visState.lightbox.items = items;
    visState.lightbox.index = Math.max(0, Math.min(startIndex || 0, items.length - 1));
    visState.lightbox.zoomed = false;
    const modal = ensureLightboxModal();
    modal.classList.remove("hidden");
    renderLightboxSlide();
  }

  function closeLightbox() {
    visState.lightbox.open = false;
    const modal = document.getElementById("visLightboxModal");
    if (modal) modal.classList.add("hidden");
  }

  function stepLightbox(delta) {
    const lb = visState.lightbox;
    if (!lb.open || lb.items.length <= 1) return;
    lb.index = (lb.index + delta + lb.items.length) % lb.items.length;
    lb.zoomed = false;
    renderLightboxSlide();
  }

  function renderLightboxSlide() {
    const lb = visState.lightbox;
    const item = lb.items[lb.index];
    if (!item) return;
    const mediaEl = document.getElementById("visLbMedia");
    const bodyEl = document.getElementById("visLbBody");
    const cntEl = document.getElementById("visLbCounter");
    if (cntEl) cntEl.textContent = `${lb.index + 1} / ${lb.items.length}`;

    if (mediaEl) {
      const arrows = lb.items.length > 1
        ? `<button type="button" class="vis-nav-arrow prev" id="visLbPrev">‹</button><button type="button" class="vis-nav-arrow next" id="visLbNext">›</button>`
        : "";
      if (item.videoUrl) {
        const pVid = buildMediaProxyUrl(item.videoUrl, "", "raw", visState.meta);
        mediaEl.innerHTML = `<video class="vis-lb-video" controls autoplay playsinline referrerpolicy="no-referrer"><source src="${esc(pVid)}" type="video/mp4" /><source src="${esc(item.videoUrl)}" type="video/mp4" /></video>${arrows}`;
      } else {
        mediaEl.innerHTML = `${imgHtml(item.img, { cls: `vis-lb-img ${lb.zoomed ? "zoomed" : ""}`, alt: item.title || "preview" })}${arrows}`;
      }
      const pBtn = document.getElementById("visLbPrev");
      const nBtn = document.getElementById("visLbNext");
      if (pBtn) pBtn.addEventListener("click", () => stepLightbox(-1));
      if (nBtn) nBtn.addEventListener("click", () => stepLightbox(1));
    }

    if (bodyEl) {
      const n = item.note;
      const urlToCopy = (item.img && (item.img.originalUrl || item.img.primary)) || item.videoUrl || "";
      const proxyUrl = item.img ? buildMediaProxyUrl(item.img.originalUrl || item.img.primary, item.img.fileid, "jpg", visState.meta) : "";
      let html = "";
      if (n) {
        html += `
          <div class="vis-stage-author" style="margin-bottom:10px;">
            <div class="vis-author-left">
              ${n.user.avatar ? imgHtml(n.user.avatar, { cls: "vis-avatar-sm", alt: n.user.nickname }) : '<span class="vis-avatar-placeholder sm"></span>'}
              <div>
                <div class="vis-author-title">${esc(n.user.nickname)}</div>
                <div class="label-muted mono" style="font-size:11px;">${n.ipLocation ? esc(n.ipLocation) + " · " : ""}${esc(formatTime(n.timestamp))}</div>
              </div>
            </div>
          </div>
          <h4 class="vis-stage-title">${esc(n.title)}</h4>
          <div class="vis-stage-desc">${renderRichText(n.desc, true)}</div>
          <div class="vis-metrics-row" style="margin-top:12px;">
            <span class="vis-metric">♥ <strong>${esc(formatCount(n.likes))}</strong></span>
            <span class="vis-metric">★ <strong>${esc(formatCount(n.collects))}</strong></span>
            <span class="vis-metric">💬 <strong>${esc(formatCount(n.comments))}</strong></span>
          </div>
          <div class="vis-chain-bar" style="margin-top:12px;">
            ${n.id ? `<button type="button" class="btn btn-primary btn-xs" data-lb-action="call-detail" data-note-id="${esc(n.id)}" data-xsec="${esc(n.xsecToken)}">查详情</button>` : ""}
            ${n.id ? `<button type="button" class="btn btn-secondary btn-xs" data-lb-action="call-comments" data-note-id="${esc(n.id)}">查评论</button>` : ""}
            ${n.user.id ? `<button type="button" class="btn btn-secondary btn-xs" data-lb-action="call-user" data-user-id="${esc(n.user.id)}">查作者</button>` : ""}
          </div>`;
      } else {
        html += `<h4 class="vis-stage-title">${esc(item.title || "媒体预览")}</h4>`;
        if (item.subtitle) html += `<div class="vis-stage-desc">${esc(item.subtitle)}</div>`;
        if (item.siblingTexts && item.siblingTexts.length) {
          html += `<div class="kv-list" style="margin-top:10px;">${item.siblingTexts.map(([k, v]) => `<div class="kv-item"><span class="kv-k mono">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`).join("")}</div>`;
        }
      }
      html += `<div class="vis-lb-meta">
        ${item.img && item.img.width ? `<span class="pill pill-muted">${item.img.width}×${item.img.height}</span>` : ""}
        ${item.path ? `<span class="pill pill-muted mono">${esc(item.path)}</span>` : ""}
      </div>
      <div class="btn-row btn-row-wrap" style="margin-top:10px;">
        ${urlToCopy ? `<button type="button" class="btn btn-secondary btn-xs" id="visLbCopyUrl">复制图片链接</button>` : ""}
        ${urlToCopy ? `<a class="btn btn-ghost btn-xs" href="${esc(urlToCopy)}" target="_blank" rel="noopener noreferrer">新标签打开 ↗</a>` : ""}
        ${proxyUrl ? `<a class="btn btn-ghost btn-xs" href="${esc(proxyUrl)}" target="_blank" rel="noopener noreferrer">代理打开 JPG ↗</a>` : ""}
      </div>`;
      bodyEl.innerHTML = html;

      const copyBtn = document.getElementById("visLbCopyUrl");
      if (copyBtn) {
        copyBtn.addEventListener("click", () => {
          if (visState.callbacks.onCopy) visState.callbacks.onCopy(urlToCopy, "已复制媒体链接");
        });
      }
      bodyEl.querySelectorAll("[data-lb-action]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const act = btn.dataset.lbAction;
          closeLightbox();
          dispatchChainAction(act, btn.dataset);
        });
      });
      bodyEl.querySelectorAll('[data-action="search-tag"]').forEach((btn) => {
        btn.addEventListener("click", () => {
          closeLightbox();
          if (visState.callbacks.onSearchTag) visState.callbacks.onSearchTag(btn.dataset.tag);
        });
      });
    }
  }

  document.addEventListener("keydown", (e) => {
    if (!visState.lightbox.open) return;
    if (e.key === "Escape") {
      e.stopPropagation();
      closeLightbox();
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      stepLightbox(-1);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      stepLightbox(1);
    }
  });

  // ==========================================================================
  // Event Binding & Action Dispatch
  // ==========================================================================
  function dispatchChainAction(action, ds) {
    const cb = visState.callbacks || {};
    const force = ds && ds.force === "1";
    if (action === "call-detail" && cb.onCallDetail) cb.onCallDetail(ds.noteId, ds.xsec || "", force);
    else if (action === "call-comments" && cb.onCallComments) cb.onCallComments(ds.noteId, force);
    else if (action === "call-subcomments" && cb.onCallSubComments) cb.onCallSubComments(ds.noteId, ds.commentId, force);
    else if (action === "call-user" && cb.onCallUser) cb.onCallUser(ds.userId, force);
    else if (action === "search-tag" && cb.onSearchTag) cb.onSearchTag(ds.tag);
    else if (action === "next-cursor" && cb.onNextCursor) cb.onNextCursor(ds.cursor);
    else if (action === "next-page" && cb.onNextPage) cb.onNextPage();
    else if (action === "locate-json" && cb.onLocateJson) cb.onLocateJson(ds.query);
  }

  function bindContainerEvents(el) {
    const fInput = el.querySelector("#visFilterInput");
    if (fInput) {
      fInput.addEventListener("input", (e) => {
        const pos = e.target.selectionStart;
        visState.filterText = e.target.value;
        visState.selectedIdx = 0;
        visState.slideIdx = 0;
        paint();
        const nextInp = el.querySelector("#visFilterInput");
        if (nextInp) {
          nextInp.focus();
          try { nextInp.setSelectionRange(pos, pos); } catch {}
        }
      });
    }

    el.querySelectorAll("[data-vis-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        visState.viewMode = btn.dataset.visMode;
        paint();
      });
    });

    el.querySelectorAll("[data-vis-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        visState.filterType = btn.dataset.visFilter || "all";
        visState.selectedIdx = 0;
        visState.slideIdx = 0;
        paint();
      });
    });

    el.querySelectorAll("[data-select-note]").forEach((item) => {
      const selectIt = (targetIdx, focusNext) => {
        const rail = el.querySelector(".vis-rail");
        const scrollTop = rail ? rail.scrollTop : 0;
        visState.selectedIdx = targetIdx;
        visState.slideIdx = 0;
        visState.streamIdx = 0;
        visState.playLive = false;
        paint();
        const nextRail = el.querySelector(".vis-rail");
        if (nextRail) nextRail.scrollTop = scrollTop;
        if (focusNext) {
          const nextEl = el.querySelector(`[data-select-note="${targetIdx}"]`);
          if (nextEl) {
            nextEl.focus();
            nextEl.scrollIntoView({ block: "nearest" });
          }
        }
      };
      item.addEventListener("click", () => selectIt(Number(item.dataset.selectNote || 0), false));
      item.addEventListener("keydown", (e) => {
        const cur = Number(item.dataset.selectNote || 0);
        const total = el.querySelectorAll("[data-select-note]").length;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectIt(cur, true);
        } else if (e.key === "ArrowDown" && cur + 1 < total) {
          e.preventDefault();
          selectIt(cur + 1, true);
        } else if (e.key === "ArrowUp" && cur > 0) {
          e.preventDefault();
          selectIt(cur - 1, true);
        }
      });
    });

    el.querySelectorAll("[data-select-generic]").forEach((item) => {
      item.addEventListener("click", () => {
        visState.selectedIdx = Number(item.dataset.selectGeneric || 0);
        paint();
      });
    });

    el.querySelectorAll("[data-select-slide]").forEach((btn) => {
      btn.addEventListener("click", () => {
        visState.slideIdx = Number(btn.dataset.selectSlide || 0);
        visState.playLive = false;
        paint();
      });
    });

    el.querySelectorAll("[data-select-slide-open]").forEach((tile) => {
      tile.addEventListener("click", () => {
        const idx = Number(tile.dataset.selectSlideOpen || 0);
        const notes = (visState.model && visState.model.notes) || [];
        const note = notes[visState.selectedIdx] || notes[0];
        if (!note) return;
        const items = note.images.map((im) => ({ img: im, note, title: note.title }));
        openLightbox(items, idx);
      });
    });

    el.querySelectorAll("[data-slide-delta]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const notes = visState.model.kind === "note_feed" ? getFilteredNotes() : (visState.model.notes || []);
        const active = notes[visState.selectedIdx];
        if (!active || !active.images.length) return;
        const delta = Number(btn.dataset.slideDelta || 0);
        visState.slideIdx = (visState.slideIdx + delta + active.images.length) % active.images.length;
        visState.playLive = false;
        paint();
      });
    });

    el.querySelectorAll("[data-select-stream]").forEach((btn) => {
      btn.addEventListener("click", () => {
        visState.streamIdx = Number(btn.dataset.selectStream || 0);
        paint();
      });
    });

    // Waterfall card click -> open Lightbox with all images of that note + full text
    el.querySelectorAll("[data-open-note]").forEach((card) => {
      card.addEventListener("click", (e) => {
        if (e.target.closest("button, a")) return;
        const idx = Number(card.dataset.openNote || 0);
        const filtered = getFilteredNotes();
        const n = filtered[idx];
        if (!n) return;
        const items = n.images.length
          ? n.images.map((im) => ({ img: im, note: n, title: n.title }))
          : [{ img: null, videoUrl: n.video && n.video.streams[0] && n.video.streams[0].url, note: n, title: n.title }];
        openLightbox(items, 0);
      });
    });

    // Media Wall click -> open Lightbox across all extracted images
    el.querySelectorAll("[data-open-wall]").forEach((tile) => {
      tile.addEventListener("click", () => {
        const start = Number(tile.dataset.openWall || 0);
        const filtered = getFilteredNotes();
        const all = [];
        filtered.forEach((n) => {
          n.images.forEach((im) => all.push({ img: im, note: n, title: n.title }));
        });
        openLightbox(all, start);
      });
    });

    el.querySelectorAll("[data-tree-expand]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const open = btn.dataset.treeExpand === "1";
        el.querySelectorAll(".jtree-branch").forEach((d) => { d.open = open; });
      });
    });

    el.querySelectorAll("[data-copy-path]").forEach((node) => {
      node.addEventListener("click", (e) => {
        e.stopPropagation();
        if (visState.callbacks.onCopy) visState.callbacks.onCopy(node.dataset.copyPath, `已复制路径：${node.dataset.copyPath}`);
      });
    });

    el.querySelectorAll("[data-action]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const act = btn.dataset.action;
        if (act === "toggle-live") {
          visState.playLive = !visState.playLive;
          paint();
        } else if (act === "toggle-node-json") {
          visState.showNodeJson = !visState.showNodeJson;
          paint();
        } else if (act === "copy-node-json") {
          const notes = visState.model.kind === "note_feed" ? getFilteredNotes() : (visState.model.notes || []);
          const active = notes[visState.selectedIdx];
          if (active && visState.callbacks.onCopy) {
            visState.callbacks.onCopy(JSON.stringify(active._raw, null, 2), "已复制当前节点 JSON");
          }
        } else if (act === "copy-text") {
          if (visState.callbacks.onCopy) visState.callbacks.onCopy(btn.dataset.copy, "已复制");
        } else if (act === "switch-linkage") {
          visState.selectedIdx = Number(btn.dataset.noteIdx || 0);
          visState.slideIdx = 0;
          visState.viewMode = "linkage";
          paint();
        } else if (act === "open-stage-lightbox") {
          const notes = visState.model.kind === "note_feed" ? getFilteredNotes() : (visState.model.notes || []);
          const active = notes[visState.selectedIdx];
          if (!active || !active.images.length) return;
          openLightbox(active.images.map((im) => ({ img: im, note: active, title: active.title })), visState.slideIdx);
        } else if (act === "open-generic-lightbox") {
          const media = (visState.model && visState.model.mediaNodes) || [];
          const items = media.map((nd) => ({
            img: nd.img,
            videoUrl: nd.videoUrl,
            title: nd.title,
            path: nd.path,
            siblingTexts: nd.siblingTexts,
          }));
          openLightbox(items, visState.selectedIdx);
        } else if (act === "preview-comment-pic") {
          const cIdx = Number(btn.dataset.cmtIdx || 0);
          const pIdx = Number(btn.dataset.picIdx || 0);
          const c = (visState.model.comments || [])[cIdx];
          if (!c || !c.pictures.length) return;
          openLightbox(
            c.pictures.map((im) => ({
              img: im,
              title: `${c.user.nickname} 的评论配图`,
              subtitle: c.content,
            })),
            pIdx
          );
        } else if (act === "preview-profile-avatar") {
          const p = visState.model && visState.model.profile;
          if (p && p.avatar) {
            openLightbox([{ img: p.avatar, title: `${p.nickname} 的头像`, subtitle: p.desc }], 0);
          }
        } else if (act === "preview-url") {
          const im = normalizeImageObject({ url: btn.dataset.url, original: btn.dataset.orig }, visState.meta);
          if (im) openLightbox([{ img: im, title: btn.dataset.path || "图片预览", path: btn.dataset.path }], 0);
        } else {
          dispatchChainAction(act, btn.dataset);
        }
      });
    });
  }

  global.XhsResponseVisualizer = {
    render,
    getUiState,
    setCacheHints,
    analyzeResponse,
    renderJsonTreeHtml,
    openLightbox,
    closeLightbox,
    normalizeImageObject,
    buildMediaProxyUrl,
    formatAgeShort,
    _onImgError,
  };
})(window);
