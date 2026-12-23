/* NativeAI — Refined Shadow DOM SPA + SVG Icons + Full AI Readability + Clean Modals */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const ICONS = {
    spark: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l2.2 6.2L20 12l-5.8 2.8L12 21l-2.2-6.2L4 12l5.8-2.8z"/></svg>',
    server: '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/></svg>',
    shield: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7 3v6c0 5-3 8-7 9-4-1-7-4-7-9V6l7-3z"/></svg>',
    pc: '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
    pulse: '<svg class="ico" viewBox="0 0 24 24"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>',
    sliders: '<svg class="ico" viewBox="0 0 24 24"><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/></svg>',
    clock: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  };

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function decodeB64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  }

  function fmtNum(v, unit = "") {
    if (v === null || v === undefined || !Number.isFinite(Number(v))) return "—";
    const n = Number(v);
    if (unit === "bps") {
      if (Math.abs(n) >= 1e6) return (n / 1e6).toFixed(1).replace(".", ",") + " Mbps";
      if (Math.abs(n) >= 1e3) return (n / 1e3).toFixed(1).replace(".", ",") + " Kbps";
      return Math.round(n) + " bps";
    }
    const s = Number.isInteger(n)
      ? n.toLocaleString("vi-VN")
      : n.toFixed(Math.abs(n) < 10 ? 1 : 0).replace(".", ",");
    if (!unit) return s;
    const u = unit === "!r/s" ? "đọc/s" : unit === "!w/s" ? "ghi/s" : unit;
    return `${s} ${u}`;
  }

  function fmtSec(sec) {
    if (sec === null || sec === undefined || !Number.isFinite(Number(sec))) return "—";
    const s = Math.round(Number(sec));
    if (s < 60) return `${s} giây`;
    if (s < 3600) {
      const m = Math.floor(s / 60), r = s % 60;
      return r ? `${m}p ${r}s` : `${m} phút`;
    }
    return `${Math.floor(s / 3600)}g ${Math.floor((s % 3600) / 60)}p`;
  }

  function fmtHm(ts) {
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return "";
    const vn = new Date(d.getTime() + 7 * 3600 * 1000);
    return `${String(vn.getUTCHours()).padStart(2, "0")}:${String(vn.getUTCMinutes()).padStart(2, "0")}`;
  }

  function fmtUsd(nusd) {
    if (!Number.isFinite(Number(nusd))) return "—";
    return (Number(nusd) / 1e9).toFixed(4).replace(".", ",") + " USD";
  }

  function shortDate(s) {
    const raw = String(s || "").trim();
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})/.exec(raw);
    if (m) return `${m[3]}/${m[2]}/${m[1]} ${m[4]}`;
    return raw.replace(/ \+07$/, "");
  }

  function buildUrl(params) {
    const q = new URLSearchParams();
    q.set("action", "securitylab.ai.view");
    for (const [k, v] of Object.entries(params)) {
      if (v !== null && v !== undefined && v !== "" && !(k === "window" && v === "1h")) {
        q.set(k, String(v));
      }
    }
    return "zabbix.php?" + q.toString();
  }

  function metricLabel(name, key) {
    if (key === "system.cpu.util" || name === "CPU utilization") return "CPU";
    if (key === "vm.memory.util" || name === "Memory utilization") return "RAM";
    if (/vfs\.fs\./.test(key || "")) return (key || "").includes("C:") ? "Ổ C:" : "Ổ đĩa /";
    const m = /^Interface (.+): Bits (received|sent)$/.exec(name || "");
    if (m) return `${m[2] === "sent" ? "Gửi" : "Nhận"} · ${m[1]}`;
    return name || key || "Chỉ số";
  }

  const STATE_MESSAGES = {
    reused: ["info", "Đã tìm thấy báo cáo AI hợp lệ trùng khớp trong lịch sử (không phát sinh chi phí gọi mới)."],
    completed: ["ok", "Đã phân tích xong bằng DeepSeek AI và cập nhật báo cáo mới."],
    failed_validation: ["err", "Phản hồi AI không đạt kiểm chứng độ tin cậy. Dữ liệu giám sát vẫn hiển thị đầy đủ."],
    duplicate_blocked: ["warn", "Ảnh chụp dữ liệu này đã có lượt gọi AI trước đó chưa hợp lệ, nên hệ thống chặn gọi lặp để tránh phát sinh chi phí vô ích. Hãy chờ ảnh chụp dữ liệu mới hoặc kiểm tra đối soát/lịch sử."],
    pricing_review_required: ["warn", "Đơn giá DeepSeek đã quá hạn rà soát (> 30 ngày) nên hệ thống tạm khóa gọi API trả phí. Cần kiểm tra và cập nhật cấu hình đơn giá trước khi tiếp tục."],
    needs_review: ["err", "Lượt gọi DeepSeek chưa xác nhận đầy đủ trạng thái lưu trữ và đang ở chế độ chờ đối soát. Hãy kiểm tra lịch sử/đối soát trước khi gửi yêu cầu mới."],
    pre_dispatch_invalid: ["warn", "Ảnh chụp dữ liệu đã quá hạn tươi (5 phút) ngay trước khi gửi tới DeepSeek nên lượt gọi đã được hủy an toàn (không mất phí). Vui lòng bấm Phân tích bằng AI lại."],
    scope_mismatch: ["warn", "Phạm vi thiết bị, khung thời gian hoặc sự cố không khớp với phiên xác nhận. Vui lòng bấm Phân tích bằng AI lại trên đúng phạm vi đang xem."],
    expired: ["warn", "Phiên xác nhận đã hết hạn (quá 2 phút) hoặc đã được sử dụng. Vui lòng bấm Phân tích bằng AI lại."],
    invalid_event: ["warn", "Vui lòng chọn một sự cố hợp lệ."],
    busy: ["warn", "Hệ thống đang xử lý một lượt phân tích khác. Vui lòng chờ hoàn tất rồi thử lại."],
    cooldown_prepare: ["warn", "Vui lòng chờ 5 giây giữa hai lần chuẩn bị dữ liệu phân tích."],
    cooldown: ["warn", "Hệ thống đang trong thời gian chờ giữa hai lượt gọi DeepSeek (5 phút)."],
    paid_disabled: ["warn", "Chế độ gọi DeepSeek API trả phí đang tắt trên máy chủ."],
    reconciliation_required: ["warn", "Cần đối soát lượt gọi API trước đó trước khi gửi yêu cầu phân tích mới."],
    stale: ["warn", "Ảnh chụp dữ liệu vừa chuẩn bị đã quá hạn tươi — vui lòng bấm cập nhật và thử lại."],
    budget_blocked: ["err", "Yêu cầu vượt hạn mức ngân sách đã cấu hình."],
    policy_limit: ["err", "Dữ liệu gửi đi vượt giới hạn an toàn. Hãy thu hẹp phạm vi thiết bị hoặc khung thời gian."],
    api_error: ["err", "Không kết nối được DeepSeek API hoặc API trả lỗi. Dữ liệu từ Zabbix vẫn khả dụng."],
    bridge_unavailable: ["err", "Chưa kết nối được dịch vụ phân tích (zabbix-ai-native)."],
    error: ["err", "Không chuẩn bị được dữ liệu phân tích."],
  };

  const PREV_STATE_VI = {
    failed_validation: "không đạt kiểm chứng",
    legacy_failed_validation: "không đạt kiểm chứng ở bản lưu cũ",
    api_error: "lỗi gọi DeepSeek API",
    needs_review: "đang chờ đối soát",
    reserved: "đang chờ xử lý",
    pre_dispatch_rejected: "hết hạn tươi trước khi gửi",
  };

  const FAILED_OR_BLOCKED_STATES = new Set([
    "api_error", "needs_review", "duplicate_blocked", "pre_dispatch_invalid",
    "policy_limit", "budget_blocked", "pricing_review_required", "reconciliation_required",
    "paid_disabled", "cooldown", "cooldown_prepare", "scope_mismatch",
    "stale", "expired", "busy", "bridge_unavailable", "error",
  ]);

  const EFF_META = {
    effective_with_evidence: ["Đã chặn · Hiệu quả rõ", "pill-ok"],
    improved_inconclusive: ["Đã chặn · Đã gỡ / Cần đối chiếu", "pill-warn"],
    not_effective: ["Can thiệp chưa hiệu quả", "pill-danger"],
    insufficient_data: ["Chưa đủ mẫu hậu kiểm", "pill-muted"],
    no_response_action: ["Chỉ cảnh báo (không can thiệp)", "pill-muted"],
  };

  const SYS_STATUS = {
    healthy: ["Hệ thống ổn định", "pill-ok"],
    watch: ["Cần theo dõi", "pill-warn"],
    degraded: ["Suy giảm hiệu năng", "pill-warn"],
    critical: ["Có rủi ro cao", "pill-danger"],
  };

  const ACTION_TONE_CLS = {
    ok: "pill-ok",
    warn: "pill-warn",
    danger: "pill-danger",
    info: "pill-info",
  };

  const PRIO_META = {
    high: ["Ưu tiên cao", "pill-danger", "sev-high"],
    medium: ["Trung bình", "pill-warn", "sev-medium"],
    low: ["Thấp", "pill-info", ""],
  };

  function start() {
    const hostEl = document.getElementById("nai-app-root");
    if (!hostEl || hostEl.shadowRoot || !hostEl.dataset.payload) return;

    let data;
    try {
      data = JSON.parse(decodeB64(hostEl.dataset.payload));
    } catch {
      hostEl.textContent = "Không đọc được dữ liệu Phân tích AI.";
      return;
    }
    const cssText = hostEl.dataset.css ? decodeB64(hostEl.dataset.css) : "";
    hostEl.removeAttribute("data-payload");
    hostEl.removeAttribute("data-css");

    const shadow = hostEl.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = cssText;
    const app = document.createElement("div");
    app.className = "app";
    shadow.append(style, app);

    const mode = data.mode === "incident" ? "incident" : "system";
    const page = data.page || {};
    const live = page.live || null;
    const report = page.report || null;
    const freshness = page.report_freshness || { is_stale: false, reasons: [] };
    const evLookup = (report && report.evidence_lookup) || {};
    const selectedHost = data.selected_host || "";
    const selectedWindow = data.selected_window || "1h";
    const selectedEventId = data.selected_event_id || "";
    const isPartialRun = Boolean(report && !report.usable && report.display_mode === "partial" && report.structured);
    const structured = report && (report.usable || isPartialRun) && report.structured ? report.structured : null;
    const displayReview = (report && report.display_review) || null;

    let aiSubtab = "findings";
    let showPriorSteps = false;
    let selectedSeriesId = "";
    let isSubmitting = false;

    const allTrend = (live && live.trend_rows) || [];
    const chartSeries = allTrend
      .map((r) => {
        let thresh = null, timeleft = null;
        for (const w of r.warnings || []) {
          if (w.threshold !== null && w.threshold !== undefined && Number.isFinite(Number(w.threshold)) && Number(w.threshold) > 0) thresh = Number(w.threshold);
          if (w.state === "finite_threshold_estimate" && Number.isFinite(Number(w.seconds))) timeleft = Number(w.seconds);
        }
        const rawSigGaps = Array.isArray(r.significant_gaps)
          ? r.significant_gaps
          : (Array.isArray(r.window_stats?.significant_gaps) ? r.window_stats.significant_gaps : null);
        return {
          id: `${r.host}::${r.metric_key || r.ref}`,
          host: r.host,
          label: metricLabel(r.metric, r.metric_key),
          fullName: r.metric,
          units: r.units || "",
          state: r.state,
          actual: r.actual,
          forecast: r.forecast,
          horizon: r.horizon || "",
          direction: r.direction || r.window_stats?.direction || "insufficient_data",
          points: r.series_points || [],
          samples: Number(r.window_stats?.samples ?? (r.series_points || []).length),
          gapThreshold: Number(r.gap_threshold_seconds || r.window_stats?.gap_threshold_seconds || 0) || null,
          maxGapSec: Number(r.window_stats?.max_any_gap_seconds || r.window_stats?.max_gap_seconds || 0) || 0,
          significantGap: Boolean(r.window_stats?.significant_gap || (Array.isArray(rawSigGaps) && rawSigGaps.length > 0)),
          significantGaps: rawSigGaps,
          windowStartTs: Number(r.window_start_ts || r.window_stats?.window_start_ts || 0) || null,
          windowEndTs: Number(r.window_end_ts || r.window_stats?.window_end_ts || 0) || null,
          trailingGapSec: Number(r.window_stats?.trailing_gap_seconds || 0) || 0,
          threshold: thresh,
          timeleft,
          mae: r.backtest?.forecast_error?.mae ?? null,
          pmae: r.backtest?.persistence_error?.mae ?? null,
        };
      });

    if (chartSeries.length) {
      const pref =
        chartSeries.find((s) => s.state === "ready" && s.points.length >= 2 && s.label === "RAM") ||
        chartSeries.find((s) => s.state === "ready" && s.points.length >= 2 && s.label === "CPU") ||
        chartSeries.find((s) => s.state === "ready" && s.points.length >= 2) ||
        chartSeries.find((s) => s.points.length >= 2) ||
        chartSeries[0];
      selectedSeriesId = pref.id;
    }

    const isFailedRun = Boolean((report && !report.usable && !isPartialRun) || (data.state === "failed_validation" && !isPartialRun));

    function itemReviewHtml(item) {
      if (!item || (!item.reviewBadge && !item.zabbixFact)) return "";
      const parts = [];
      if (item.reviewReason) {
        parts.push(`<p class="item-text" style="color:#fcd34d;font-size:12.5px"><b>Cần đối chiếu:</b> ${esc(item.reviewReason)}</p>`);
      }
      if (item.zabbixFact) {
        parts.push(`<p class="item-text" style="color:#93c5fd;font-size:12.5px"><b>Theo Zabbix:</b> ${esc(item.zabbixFact)}</p>`);
      }
      return parts.join("");
    }

    function normalizeAI() {
      if (!report || (!report.usable && !isPartialRun)) {
        return {
          hasAI: false,
          isFailed: isFailedRun,
          isPartial: false,
          badge: isFailedRun ? ["Chưa đạt kiểm chứng", "pill-danger"] : ["Tổng hợp tự động", "pill-info"],
          headline: mode === "system"
            ? (selectedHost ? `Tổng hợp giám sát trực tiếp · ${selectedHost}` : "Tổng hợp giám sát trực tiếp toàn hệ thống")
            : "Tổng hợp dữ liệu sự cố trực tiếp từ Zabbix",
          summary: (live && live.prose_summary) || "Bấm Phân tích bằng AI ở góc trên để nhận đánh giá từ DeepSeek.",
          findings: [],
          recs: [],
          forecastNote: "",
          limitations: [],
        };
      }
      if (structured && mode === "system") {
        const oa = structured.overall_assessment || {};
        const fa = structured.forecast_assessment || {};
        const normCnt = (report.normalization_applied || []).length;
        return {
          hasAI: true,
          isFailed: false,
          isPartial: isPartialRun,
          normalizedCount: normCnt,
          badge: isPartialRun
            ? ["Một số nhận định cần đối chiếu", "pill-warn"]
            : (freshness.is_stale ? [`Báo cáo lịch sử #${report.run_id}`, "pill-warn"] : (SYS_STATUS[oa.status] || SYS_STATUS.watch)),
          headline: oa.headline || "Đánh giá tổng quan hệ thống",
          summary: oa.summary || "",
          summaryIsZabbixFallback: oa._summary_source === "zabbix_fallback",
          findings: (structured.priority_findings || []).map((f) => ({
            tag: { anomaly: "Bất thường", correlation: "Tương quan", bottleneck: "Điểm nghẽn", incident: "Sự cố", service: "Dịch vụ", monitoring_gap: "Giám sát" }[f.category] || "Phát hiện",
            sev: f._review_badge ? "sev-medium" : (f.severity === "high" ? "sev-high" : f.severity === "medium" ? "sev-medium" : "sev-ok"),
            title: f.title || "",
            text: `${f.detail || ""}${f.evidence_basis ? " (" + f.evidence_basis + ")" : ""}`,
            refs: f.refs || [],
            reviewBadge: f._review_badge || "",
            reviewReason: f._review_reason || "",
            zabbixFact: f._zabbix_fact || "",
          })),
          recs: (structured.recommendations || []).map((r) => ({
            priority: r.priority || "medium",
            target: r.target || "Hệ thống",
            title: r.action || "",
            detail: `Lý do: ${r.reason || ""}${r.verification ? " · Kiểm tra: " + r.verification : ""}`,
            refs: r.refs || [],
            reviewBadge: r._review_badge || "",
            reviewReason: r._review_reason || "",
            zabbixFact: r._zabbix_fact || "",
          })),
          forecastNote: `${fa.headline || ""}\n${fa.detail || ""}`.trim(),
          forecastHighlights: fa.highlights || [],
          limitations: (structured.data_limitations || []).map((l) => l.detail || ""),
        };
      }
      if (structured && mode === "incident") {
        const ia = structured.incident_assessment || {};
        const re = structured.response_effectiveness || {};
        const imp = structured.impact_assessment || {};
        const rr = structured.residual_and_recurrence_risk || {};
        const ap = structured.action_plan || {};
        const findings = [];
        for (const h of structured.root_cause_hypotheses || []) {
          findings.push({
            tag: "Nguyên nhân",
            sev: h._review_badge ? "sev-medium" : (h.likelihood === "high" ? "sev-high" : "sev-medium"),
            title: h.hypothesis || "",
            text: `${h.basis || ""}${h.alternative_note ? " Lưu ý: " + h.alternative_note : ""}`,
            refs: h.refs || [],
            reviewBadge: h._review_badge || "",
            reviewReason: h._review_reason || "",
            zabbixFact: h._zabbix_fact || "",
          });
        }
        if (re.summary) {
          findings.push({
            tag: "Phản ứng tự động",
            sev: re._review_badge ? "sev-medium" : (re.verdict === "effective_with_evidence" ? "sev-ok" : "sev-medium"),
            title: (EFF_META[re.verdict] || ["Đánh giá phản ứng"])[0],
            text: `${re.summary} ${re.before_after_comparison || ""} ${re.undo_and_recurrence_note || ""}`.trim(),
            refs: re.refs || [],
            reviewBadge: re._review_badge || "",
            reviewReason: re._review_reason || "",
            zabbixFact: re._zabbix_fact || "",
          });
        }
        if (imp.service_impact || rr.detail) {
          findings.push({
            tag: "Tác động & Rủi ro",
            sev: rr.level === "high" ? "sev-high" : "sev-medium",
            title: imp.scope || "Phạm vi ảnh hưởng & tái diễn",
            text: `${imp.service_impact || ""} ${imp.evidence_consistency || ""} ${rr.detail || ""}`.trim(),
            refs: [...new Set([...(imp.refs || []), ...(rr.refs || [])])],
            reviewBadge: imp._review_badge || rr._review_badge || "",
            reviewReason: imp._review_reason || rr._review_reason || "",
            zabbixFact: imp._zabbix_fact || rr._zabbix_fact || "",
          });
        }
        const recs = [];
        for (const [tier, prio, lbl] of [["immediate", "high", "Làm ngay"], ["verification", "medium", "Xác minh"], ["long_term", "low", "Dài hạn"]]) {
          for (const a of ap[tier] || []) {
            recs.push({
              priority: prio,
              target: `${lbl} · ${a.target || ""}`,
              title: a.action || "",
              detail: `${a.reason || ""}${a.verification ? " · Kiểm tra: " + a.verification : ""}`,
              refs: a.refs || [],
              reviewBadge: a._review_badge || "",
              reviewReason: a._review_reason || "",
              zabbixFact: a._zabbix_fact || "",
            });
          }
        }
        const actStatus = (live && live.action_status) || { label: "Cần xác minh", tone: "warn", reason: "Đang xem báo cáo đã lưu, cần đối chiếu dữ liệu trực tiếp." };
        return {
          hasAI: true,
          isPartial: isPartialRun,
          badge: isPartialRun
            ? ["Một số nhận định cần đối chiếu", "pill-warn"]
            : [actStatus.label || "Cần xác minh", ACTION_TONE_CLS[actStatus.tone] || "pill-warn"],
          badgeReason: isPartialRun ? "Chỉ hiển thị các mục độc lập đã qua lọc an toàn; các mục sai hoặc thiếu căn cứ đã bị ẩn." : (actStatus.reason || ""),
          headline: ia.nature || "Kết luận điều tra sự cố",
          summary: `${ia.summary || ""} ${ia.closure_interpretation || ""}`.trim(),
          findings,
          recs,
          limitations: (structured.data_limitations || []).map((l) => l.detail || ""),
        };
      }
      const fullSum = String(report.summary_text || "").trim();
      const splitMatch = fullSum.match(/^(.+?[.!?])\s+([\s\S]+)$/);
      return {
        hasAI: true,
        isFailed: false,
        normalizedCount: (report.normalization_applied || []).length,
        badge: freshness.is_stale ? [`Báo cáo lịch sử #${report.run_id}`, "pill-warn"] : ["Đã phân tích", "pill-ok"],
        headline: splitMatch ? splitMatch[1] : (fullSum || "Tóm tắt phân tích AI"),
        summary: splitMatch ? splitMatch[2] : "",
        findings: (report.findings || []).map((f) => ({
          tag: { observation: "Quan sát", hypothesis: "Nguyên nhân", prediction: "Dự báo", limitation: "Giới hạn" }[f.type] || "Nhận định",
          sev: f.type === "hypothesis" ? "sev-medium" : "sev-ok",
          title: f.title || "Nhận định chi tiết",
          text: f.text || "",
          refs: f.refs || [],
        })),
        recs: (report.recommendations || []).map((r) => ({
          priority: r.priority || "medium",
          target: "Khuyến nghị",
          title: r.text || "",
          detail: "",
          refs: r.refs || [],
        })),
        forecastNote: "",
        limitations: [],
      };
    }

    const aiData = normalizeAI();

    const KIND_VI = {
      metric: "Chỉ số giám sát", evidence: "Chỉ số đo sự cố", recovery_evidence: "Mẫu đo hậu kiểm",
      forecast: "Chuỗi dự báo", early_warning: "Cảnh báo sớm", event: "Sự kiện Zabbix",
      trigger: "Trigger Zabbix", host: "Thiết bị giám sát", defense_response: "Nhật ký phản ứng 3 cấp độ",
      active_problems: "Sự cố đang mở", recent_events: "Sự kiện gần đây", recent_event_group: "Nhóm sự kiện lặp",
      unmonitored_problems: "Cảnh báo không còn giám sát", unverified_problems: "Cảnh báo chưa xác minh",
      service_summary: "Nhóm dịch vụ", system_summary: "Tổng hợp hệ thống",
    };

    function refsHtml(refs, title = "") {
      if (!refs || !refs.length) return "";
      const shown = refs.slice(0, 3);
      const extra = refs.length - shown.length;
      const allAttr = esc(refs.join(","));
      return `<div class="refs">${shown.map((r) => `<button type="button" class="ref-btn" data-ref="${esc(r)}">${esc(r)}</button>`).join("")}${extra > 0 ? `<button type="button" class="ref-btn" data-refs-all="${allAttr}" data-refs-title="${esc(title)}" title="Xem toàn bộ ${refs.length} bằng chứng của mục này">+${extra}</button>` : ""}</div>`;
    }

    function submitNativeForm(action, fields) {
      const form = document.createElement("form");
      form.method = "POST";
      form.action = "zabbix.php";
      form.style.display = "none";
      for (const [k, v] of Object.entries({ action, ...fields })) {
        const inp = document.createElement("input");
        inp.type = "hidden";
        inp.name = k;
        inp.value = String(v ?? "");
        form.appendChild(inp);
      }
      document.body.appendChild(form);
      form.submit();
    }

    function openModal(title, bodyHtml) {
      const dlg = shadow.getElementById("nai-modal");
      shadow.getElementById("nai-m-title").textContent = title;
      shadow.getElementById("nai-m-body").innerHTML = bodyHtml;
      if (!dlg.open) dlg.showModal();
    }

    function openConfirmModal() {
      const info = data.prepare_info || {};
      const plan = info.plan || {};
      const winLbl = selectedWindow === "24h" ? "24 giờ" : selectedWindow === "6h" ? "6 giờ" : "1 giờ";
      const scopeTxt = mode === "system"
        ? `${selectedHost || "Toàn hệ thống"} (${winLbl})`
        : `Sự cố #${plan.event_id || selectedEventId}`;
      const pBytes = Number(info.prompt_bytes || plan.prompt_bytes || 0);
      const maxBytes = Number(info.max_prompt_bytes || 65536);
      const sizeTxt = pBytes > 0
        ? ` · Kích thước gói dữ liệu <b>${esc(pBytes.toLocaleString("vi-VN"))}</b> / ${esc(maxBytes.toLocaleString("vi-VN"))} byte`
        : "";
      openModal(
        "Xác nhận phân tích bằng DeepSeek AI",
        `<p style="margin:0;color:#cbd5e1">Phạm vi phân tích: <b>${esc(scopeTxt)}</b> · <b>${esc(plan.evidence || 0)}</b> dữ kiện đã chuẩn hóa${sizeTxt} · Mức giữ chỗ tối đa <b>${esc(fmtUsd(info.reservation || 0))}</b>.</p>
         <label class="confirm-check">
           <input type="checkbox" id="nai-c-ok">
           <span>Tôi xác nhận gửi bản tóm tắt dữ liệu giám sát (không chứa mật khẩu hay khóa bảo mật) tới DeepSeek để phân tích.</span>
         </label>
         <div class="confirm-btns">
           <button type="button" class="btn btn-ghost" id="nai-c-cancel" data-close>Hủy</button>
           <button type="button" class="btn btn-primary" id="nai-c-send" disabled>${ICONS.spark} Gửi phân tích ngay</button>
         </div>`
      );
      const chk = shadow.getElementById("nai-c-ok");
      const send = shadow.getElementById("nai-c-send");
      const cancel = shadow.getElementById("nai-c-cancel");
      chk.focus();
      chk.addEventListener("change", () => { send.disabled = !chk.checked || isSubmitting; });
      send.addEventListener("click", () => {
        if (isSubmitting || !chk.checked) return;
        isSubmitting = true;
        chk.disabled = true;
        send.disabled = true;
        if (cancel) cancel.disabled = true;
        send.textContent = "Đang phân tích bằng AI…";
        submitNativeForm("securitylab.ai.execute", {
          [data.csrf_name]: data.csrf_execute,
          mode,
          confirmation: data.confirmation,
          approve: "yes",
          host: selectedHost,
          window: selectedWindow,
          event_id: selectedEventId,
        });
      });
    }

    function renderForecastSvg() {
      const box = shadow.getElementById("nai-chart-svg");
      const kpiBox = shadow.getElementById("nai-chart-kpis");
      if (!box) return;
      const s = chartSeries.find((x) => x.id === selectedSeriesId) || chartSeries[0];
      if (!s) {
        box.innerHTML = `<div style="padding:55px 16px;text-align:center;color:var(--dim)">Chưa có chuỗi dữ liệu trong khung thời gian này.</div>`;
        if (kpiBox) kpiBox.innerHTML = "";
        return;
      }
      const pts = (s.points || [])
        .map((p) => [Number(p[0]), Number(p[1])])
        .filter((p) => Number.isFinite(p[0]) && Number.isFinite(p[1]))
        .sort((a, b) => a[0] - b[0]);

      const W = 560, H = 206, L = 50, R = 18, T = 18, B = 26;
      const pW = W - L - R, pH = H - T - B;
      const mk = (tag, attrs = {}, txt = null) => {
        const n = document.createElementNS(SVG_NS, tag);
        for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
        if (txt !== null) n.textContent = txt;
        return n;
      };

      // Honest empty-data SVG when 0 samples exist in window
      if (!pts.length) {
        const svg = mk("svg", { viewBox: `0 0 ${W} ${H}` });
        for (let g = 0; g <= 3; g++) {
          const y = T + pH - (g / 3) * pH;
          svg.append(mk("line", { x1: L, y1: y, x2: W - R, y2: y, stroke: "#1f2b38" }));
        }
        svg.append(mk("rect", {
          x: L, y: T, width: pW, height: pH,
          fill: "rgba(148,163,184,0.12)", stroke: "#475569", "stroke-dasharray": "4 4", rx: "4",
          "data-gap-kind": "full_missing",
        }));
        svg.append(mk("text", { x: L + pW / 2, y: T + pH / 2 - 4, fill: "#cbd5e1", "font-size": "12", "font-weight": "600", "text-anchor": "middle" }, "Thiếu dữ liệu"));
        svg.append(mk("text", { x: L + pW / 2, y: T + pH / 2 + 14, fill: "#94a3b8", "font-size": "11", "text-anchor": "middle" }, "Không có mẫu đo nào trong khung thời gian này"));
        if (s.windowStartTs && s.windowEndTs && s.windowEndTs > s.windowStartTs) {
          for (let g = 0; g <= 2; g++) {
            const t = s.windowStartTs + (g / 2) * (s.windowEndTs - s.windowStartTs);
            const anchor = g === 0 ? "start" : g === 2 ? "end" : "middle";
            svg.append(mk("text", { x: L + (g / 2) * pW, y: H - 6, fill: "#8a9bb0", "font-size": "11.5", "text-anchor": anchor }, fmtHm(t)));
          }
        }
        box.innerHTML = "";
        box.append(svg);
        if (kpiBox) {
          kpiBox.innerHTML = `
            <div class="mini-kpi"><span>Hiện tại</span><strong>—</strong></div>
            <div class="mini-kpi"><span>Dự báo</span><strong style="color:#94a3b8">Chưa đủ mẫu</strong></div>
            <div class="mini-kpi"><span>Xu hướng</span><strong>— Chưa đủ mẫu</strong></div>
          `;
        }
        return;
      }

      const hasFc = s.state === "ready" && s.forecast !== null && Number.isFinite(Number(s.forecast));
      const first = pts[0];
      const last = pts[pts.length - 1];
      let axisMinT = (s.windowStartTs && s.windowStartTs <= first[0]) ? s.windowStartTs : first[0];
      let axisMaxT = (s.windowEndTs && s.windowEndTs >= last[0]) ? s.windowEndTs : last[0];
      if (axisMaxT <= axisMinT) {
        axisMinT -= 30;
        axisMaxT += 30;
      }
      const histW = hasFc ? Math.round(pW * 0.80) : pW;
      const splitX = L + histW;
      const fcX = W - R - 10;

      const vals = pts.map((p) => p[1]);
      if (hasFc) vals.push(Number(s.forecast));
      if (s.threshold !== null) vals.push(s.threshold);
      let yMin = Math.min(...vals), yMax = Math.max(...vals);
      if (s.units === "%") {
        yMin = Math.max(0, Math.floor(yMin - 5));
        yMax = Math.min(100, Math.max(yMax + 8, yMin + 12));
      } else {
        const pad = Math.max((yMax - yMin) * 0.2, Math.abs(yMax) * 0.12, 1);
        yMin = Math.max(0, yMin - pad);
        yMax += pad;
      }
      const xOf = (t) => L + ((t - axisMinT) / Math.max(1, axisMaxT - axisMinT)) * histW;
      const yOf = (v) => T + pH - ((v - yMin) / Math.max(1e-6, yMax - yMin)) * pH;

      const svg = mk("svg", { viewBox: `0 0 ${W} ${H}` });
      const defs = mk("defs");
      const lg = mk("linearGradient", { id: "gArea", x1: "0", y1: "0", x2: "0", y2: "1" });
      lg.append(mk("stop", { offset: "0%", "stop-color": "#2dd4bf", "stop-opacity": "0.28" }));
      lg.append(mk("stop", { offset: "100%", "stop-color": "#2dd4bf", "stop-opacity": "0" }));
      defs.append(lg);
      svg.append(defs);

      if (hasFc) {
        svg.append(mk("rect", { x: splitX, y: T, width: W - R - splitX, height: pH, fill: "rgba(56,189,248,0.06)", rx: "4" }));
      }
      for (let g = 0; g <= 3; g++) {
        const val = yMin + (g / 3) * (yMax - yMin);
        const y = yOf(val);
        svg.append(mk("line", { x1: L, y1: y, x2: W - R, y2: y, stroke: "#1f2b38" }));
        svg.append(mk("text", { x: L - 6, y: y + 4, fill: "#8a9bb0", "font-size": "11.5", "text-anchor": "end" }, fmtNum(val, s.units === "%" ? "%" : "")));
      }
      // Honest linear timestamps across full window [axisMinT .. axisMaxT]
      for (let g = 0; g <= 2; g++) {
        const t = axisMinT + (g / 2) * (axisMaxT - axisMinT);
        const anchor = g === 0 ? "start" : g === 2 ? "end" : "middle";
        svg.append(mk("text", { x: xOf(t), y: H - 6, fill: "#8a9bb0", "font-size": "11.5", "text-anchor": anchor }, fmtHm(t)));
      }
      if (s.threshold !== null) {
        const yt = yOf(s.threshold);
        svg.append(mk("line", { x1: L, y1: yt, x2: W - R, y2: yt, stroke: "#f59e0b", "stroke-width": "1.3", "stroke-dasharray": "4 4" }));
        svg.append(mk("text", { x: splitX - 6, y: yt - 5, fill: "#fbbf24", "font-size": "11.5", "text-anchor": "end" }, `Ngưỡng ${fmtNum(s.threshold, s.units)}`));
      }

      // Use authoritative raw-sample significant_gaps when supplied by backend (prevents downsample-induced fake gaps!)
      const segments = [];
      const gaps = [];
      if (Array.isArray(s.significantGaps)) {
        for (const g of s.significantGaps) {
          const gs = Number(g.start_ts);
          const ge = Number(g.end_ts);
          if (Number.isFinite(gs) && Number.isFinite(ge) && ge > gs) {
            gaps.push({
              kind: g.kind || "interior",
              start_ts: Math.max(axisMinT, gs),
              end_ts: Math.min(axisMaxT, ge),
              raw_start_ts: gs,
              raw_end_ts: ge,
              duration_seconds: Number(g.duration_seconds) || Math.round(ge - gs),
            });
          }
        }
        gaps.sort((a, b) => a.start_ts - b.start_ts);
        const interiorGaps = gaps.filter((g) => g.kind === "interior");
        let curSeg = [pts[0]];
        for (let i = 1; i < pts.length; i++) {
          const tPrev = pts[i - 1][0], tCur = pts[i][0];
          const crossed = interiorGaps.some((g) => tPrev <= g.raw_start_ts && tCur >= g.raw_end_ts);
          if (crossed) {
            segments.push(curSeg);
            curSeg = [pts[i]];
          } else {
            curSeg.push(pts[i]);
          }
        }
        if (curSeg.length) segments.push(curSeg);
      } else {
        // Legacy fallback strictly for older archived payloads lacking significant_gaps
        const spanSec = Math.max(1, axisMaxT - axisMinT);
        const effGapThresh = s.gapThreshold && s.gapThreshold > 0 ? s.gapThreshold : Math.max(Math.round(spanSec * 0.12), 600);
        let curSeg = [pts[0]];
        for (let i = 1; i < pts.length; i++) {
          const dt = pts[i][0] - pts[i - 1][0];
          if (dt >= effGapThresh) {
            segments.push(curSeg);
            gaps.push({
              kind: "interior",
              start_ts: pts[i - 1][0],
              end_ts: pts[i][0],
              raw_start_ts: pts[i - 1][0],
              raw_end_ts: pts[i][0],
              duration_seconds: dt,
            });
            curSeg = [pts[i]];
          } else {
            curSeg.push(pts[i]);
          }
        }
        if (curSeg.length) segments.push(curSeg);
      }

      const hasStaleTail = gaps.some((g) => g.kind === "trailing" || g.kind === "full_missing");
      let lastGapLabelRightX = -Infinity;
      for (const g of gaps) {
        const gx1 = Math.max(L, Math.min(splitX, xOf(g.start_ts)));
        const gx2 = Math.max(gx1, Math.min(splitX, xOf(g.end_ts)));
        const gw = Math.max(2, gx2 - gx1);
        svg.append(mk("rect", {
          x: gx1, y: T, width: gw, height: pH,
          fill: "rgba(148,163,184,0.12)",
          "data-gap-kind": g.kind,
          "data-gap-start": g.raw_start_ts,
          "data-gap-end": g.raw_end_ts,
        }));
        svg.append(mk("line", { x1: gx1, y1: T, x2: gx1, y2: T + pH, stroke: "#475569", "stroke-dasharray": "3 3", "stroke-width": "1" }));
        svg.append(mk("line", { x1: gx2, y1: T, x2: gx2, y2: T + pH, stroke: "#475569", "stroke-dasharray": "3 3", "stroke-width": "1" }));
        const cx = gx1 + gw / 2;
        if (gw >= 72 && gx1 >= lastGapLabelRightX + 4) {
          svg.append(mk("text", { x: cx, y: T + pH / 2 - 2, fill: "#cbd5e1", "font-size": "10.5", "font-weight": "600", "text-anchor": "middle" }, "Thiếu dữ liệu"));
          svg.append(mk("text", { x: cx, y: T + pH / 2 + 12, fill: "#94a3b8", "font-size": "9.8", "text-anchor": "middle" }, fmtSec(g.duration_seconds)));
          lastGapLabelRightX = gx2;
        } else {
          // Compact non-overlapping marker for narrow gaps (hover reveals exact range & duration)
          svg.append(mk("rect", { x: gx1, y: T, width: Math.max(3, gw), height: 4, fill: "#f59e0b", opacity: "0.85" }));
          if (cx >= lastGapLabelRightX + 16) {
            const badgeY = T + pH / 2;
            svg.append(mk("circle", { cx, cy: badgeY, r: "6.5", fill: "rgba(245,158,11,0.22)", stroke: "#f59e0b", "stroke-width": "1" }));
            svg.append(mk("text", { x: cx, y: badgeY + 3.5, fill: "#fbbf24", "font-size": "9.5", "font-weight": "700", "text-anchor": "middle" }, "!"));
            lastGapLabelRightX = cx + 8;
          }
        }
      }

      for (const seg of segments) {
        if (seg.length === 1) {
          svg.append(mk("circle", { cx: xOf(seg[0][0]), cy: yOf(seg[0][1]), r: "3.5", fill: "#2dd4bf" }));
          continue;
        }
        const segLine = seg.map((p, i) => `${i ? "L" : "M"}${xOf(p[0]).toFixed(1)},${yOf(p[1]).toFixed(1)}`).join(" ");
        const segArea = `${segLine} L${xOf(seg[seg.length - 1][0]).toFixed(1)},${T + pH} L${xOf(seg[0][0]).toFixed(1)},${T + pH} Z`;
        svg.append(mk("path", { d: segArea, fill: "url(#gArea)" }));
        svg.append(mk("path", { d: segLine, fill: "none", stroke: "#2dd4bf", "stroke-width": "2.4", "stroke-linejoin": "round", "data-seg": "1" }));
      }
      svg.append(mk("circle", { cx: xOf(last[0]), cy: yOf(last[1]), r: "3.8", fill: "#2dd4bf" }));

      if (hasFc) {
        const y2 = yOf(Number(s.forecast));
        svg.append(mk("line", { x1: splitX, y1: T, x2: splitX, y2: T + pH, stroke: "#3b4c63", "stroke-dasharray": "3 3" }));
        if (!hasStaleTail) {
          const y1 = yOf(last[1]);
          svg.append(mk("line", { x1: xOf(last[0]), y1, x2: fcX, y2, stroke: "#38bdf8", "stroke-width": "2.4", "stroke-dasharray": "5 4", "data-fc-line": "connected" }));
        } else {
          // Do NOT bridge a stale trailing gap with a straight line into the forecast zone
          svg.append(mk("line", { x1: splitX + 8, y1: y2, x2: fcX, y2, stroke: "#38bdf8", "stroke-width": "2", "stroke-dasharray": "3 3", "data-fc-line": "disconnected" }));
          svg.append(mk("text", { x: (splitX + W - R) / 2, y: T + 11, fill: "#fbbf24", "font-size": "9.5", "text-anchor": "middle" }, "Mẫu cuối cũ"));
        }
        svg.append(mk("circle", { cx: fcX, cy: y2, r: "4.2", fill: "#38bdf8" }));
        svg.append(mk("text", { x: fcX, y: Math.max(T + (hasStaleTail ? 24 : 12), y2 - 9), fill: "#7dd3fc", "font-size": "11.5", "font-weight": "700", "text-anchor": "end" }, fmtNum(s.forecast, s.units)));
        svg.append(mk("text", { x: (splitX + W - R) / 2, y: H - 6, fill: "#7dd3fc", "font-size": "11", "font-weight": "600", "text-anchor": "middle" }, s.horizon ? `+${s.horizon}` : "Dự báo"));
      }

      const cross = mk("line", { x1: L, y1: T, x2: L, y2: T + pH, stroke: "#94a3b8", visibility: "hidden" });
      const dot = mk("circle", { cx: L, cy: T, r: "4", fill: "#fff", stroke: "#2dd4bf", "stroke-width": "2", visibility: "hidden" });
      svg.append(cross, dot);

      box.innerHTML = "";
      box.append(svg);
      const tip = document.createElement("div");
      tip.className = "chart-tip";
      tip.hidden = true;
      box.append(tip);

      svg.addEventListener("mousemove", (ev) => {
        const r = svg.getBoundingClientRect();
        if (!r.width) return;
        const mx = ((ev.clientX - r.left) / r.width) * W;
        if (hasFc && mx >= splitX && mx <= W - R) {
          cross.setAttribute("x1", fcX); cross.setAttribute("x2", fcX); cross.setAttribute("visibility", "visible");
          dot.setAttribute("visibility", "hidden");
          tip.hidden = false;
          tip.innerHTML = `<b>Dự báo${s.horizon ? " (+" + esc(s.horizon) + ")" : ""}: ${esc(fmtNum(s.forecast, s.units))}</b>${hasStaleTail ? ` · <span style="color:#fbbf24">mẫu cuối ${esc(fmtHm(last[0]))}</span>` : ""}`;
          tip.style.left = `${Math.min(Math.max(8, r.width - 175), Math.max(8, (fcX / W) * r.width - 150))}px`;
          tip.style.top = "10px";
          return;
        }
        if (mx < L || mx > splitX) {
          cross.setAttribute("visibility", "hidden");
          dot.setAttribute("visibility", "hidden");
          tip.hidden = true;
          return;
        }
        const hoverTs = axisMinT + ((mx - L) / Math.max(1, histW)) * (axisMaxT - axisMinT);
        const hitGap = gaps.find((g) => hoverTs >= g.start_ts && hoverTs <= g.end_ts);
        if (hitGap) {
          cross.setAttribute("x1", mx); cross.setAttribute("x2", mx); cross.setAttribute("visibility", "visible");
          dot.setAttribute("visibility", "hidden");
          tip.hidden = false;
          tip.innerHTML = `<b>Thiếu dữ liệu</b> · <span style="color:#9aaabd">${esc(fmtHm(hitGap.raw_start_ts))} → ${esc(fmtHm(hitGap.raw_end_ts))} (${esc(fmtSec(hitGap.duration_seconds))})</span>`;
          tip.style.left = `${Math.min(Math.max(8, r.width - 210), Math.max(8, (mx / W) * r.width + 10))}px`;
          tip.style.top = "10px";
          return;
        }
        let best = pts[0], bd = Infinity;
        for (const p of pts) {
          const d = Math.abs(p[0] - hoverTs);
          if (d < bd) { bd = d; best = p; }
        }
        const bx = xOf(best[0]), by = yOf(best[1]);
        cross.setAttribute("x1", bx); cross.setAttribute("x2", bx); cross.setAttribute("visibility", "visible");
        dot.setAttribute("cx", bx); dot.setAttribute("cy", by); dot.setAttribute("visibility", "visible");
        tip.hidden = false;
        tip.innerHTML = `<b>${esc(fmtNum(best[1], s.units))}</b> · <span style="color:#9aaabd">${esc(fmtHm(best[0]))}</span>`;
        tip.style.left = `${Math.min(Math.max(8, r.width - 130), Math.max(8, (bx / W) * r.width + 10))}px`;
        tip.style.top = "10px";
      });
      svg.addEventListener("mouseleave", () => {
        cross.setAttribute("visibility", "hidden");
        dot.setAttribute("visibility", "hidden");
        tip.hidden = true;
      });

      const effDir = pts.length < 3 ? "insufficient_data" : s.direction;
      const dirTxt = { up: "↑ Đang tăng", down: "↓ Đang giảm", stable: "→ Ổn định", insufficient_data: "— Chưa đủ mẫu" }[effDir] || "— Chưa đủ mẫu";
      const maxGapShown = gaps.length ? Math.max(...gaps.map((g) => g.duration_seconds)) : 0;
      const curLabel = hasStaleTail ? `Mẫu cuối (${fmtHm(last[0])})` : "Hiện tại";
      if (kpiBox) {
        kpiBox.innerHTML = `
          <div class="mini-kpi"><span>${esc(curLabel)}</span><strong>${esc(fmtNum(pts.length ? last[1] : s.actual, s.units))}</strong></div>
          <div class="mini-kpi"><span>Dự báo${s.horizon ? " (+" + esc(s.horizon) + ")" : ""}</span><strong style="color:#7dd3fc">${hasFc ? esc(fmtNum(s.forecast, s.units)) : "Chưa đủ mẫu"}</strong></div>
          <div class="mini-kpi"><span>Xu hướng</span><strong>${esc(dirTxt)}${gaps.length ? ` <small style="color:#fbbf24;font-weight:500">· thiếu ${gaps.length} khoảng (${esc(fmtSec(maxGapShown))})</small>` : ""}</strong></div>
        `;
      }
    }

    function formatStateMessage(code, info) {
      const meta = info || {};
      if (code === "cooldown") {
        const isSharedSys = meta.cooldown_scope === "system_shared" || mode === "system";
        const rem = Number(meta.retry_after_seconds || 0);
        const atVn = meta.retry_at_vn ? ` (từ ${meta.retry_at_vn} UTC+7)` : "";
        const waitPart = rem > 0 ? ` Có thể gọi lại sau ${fmtSec(rem)}${atVn}.` : " Vui lòng chờ hết thời gian nghỉ (5 phút) trước khi gọi lại.";
        const base = isSharedSys
          ? "Phân tích hệ thống dùng chung thời gian chờ 5 phút cho mọi thiết bị và khung thời gian."
          : "Sự cố này vừa được phân tích gần đây.";
        return ["warn", base + waitPart];
      }
      if (code === "duplicate_blocked") {
        const prev = meta.previous_state ? (PREV_STATE_VI[meta.previous_state] || meta.previous_state) : "";
        const prevTxt = prev ? ` (trạng thái lượt trước: ${prev})` : "";
        return [
          "warn",
          `Cùng ảnh chụp dữ liệu này đã có lượt gọi AI trước đó${prevTxt}, nên hệ thống chặn gọi lặp để tránh phát sinh chi phí vô ích. Hãy chờ ảnh chụp dữ liệu mới hoặc kiểm tra lịch sử/đối soát trước khi thử lại.`,
        ];
      }
      if (code === "policy_limit") {
        const pb = Number(meta.prompt_bytes || meta.plan?.prompt_bytes || 0);
        const mb = Number(meta.max_prompt_bytes || 65536);
        const detail = pb > 0 ? ` (${pb.toLocaleString("vi-VN")} / ${mb.toLocaleString("vi-VN")} byte)` : "";
        return ["err", `Dữ liệu gửi đi vượt giới hạn an toàn${detail}. Hãy thu hẹp phạm vi thiết bị hoặc khung thời gian rồi thử lại.`];
      }
      if (STATE_MESSAGES[code]) return STATE_MESSAGES[code];
      return ["warn", `Chưa thể thực hiện yêu cầu gọi DeepSeek lúc này (${code || "bị chặn bởi chính sách"}).`];
    }

    function resolveToast() {
      if (!data.state) return null;
      if (data.state === "failed_validation" && report && !report.usable) return null;
      const info = data.prepare_info || {};
      if (data.state !== "prepared") return formatStateMessage(data.state, info);
      if (data.confirmation) return null;
      let blocker = info.actual;
      if (blocker === "paid_disabled") {
        blocker = (!info.policy_enabled || !info.session_paid) ? "paid_disabled" : (info.simulation || "paid_disabled");
      }
      return formatStateMessage(blocker, info);
    }

    const attemptNotSaved = Boolean(
      data.state && (
        FAILED_OR_BLOCKED_STATES.has(data.state) ||
        (data.state === "prepared" && !data.confirmation)
      )
    );

    function render() {
      const availHosts = (live && live.available_hosts) || [];
      const rawEvents = page.events || [];
      const hasSelectedInList = !selectedEventId || rawEvents.some((e) => String(e.event_id) === String(selectedEventId));
      const eventsList = hasSelectedInList
        ? rawEvents
        : [
            {
              event_id: selectedEventId,
              hosts: [live?.host || report?.incident?.hosts?.[0]?.name || "Sự kiện đã lưu"].filter(Boolean),
              name: live?.name || report?.incident?.name || `Sự cố #${selectedEventId}`,
            },
            ...rawEvents,
          ];
      const toastInfo = resolveToast();

      const rightControls = mode === "system"
        ? `
          <select id="nai-host-sel" aria-label="Chọn thiết bị">
            <option value="">Toàn hệ thống</option>
            ${availHosts.map((h) => `<option value="${esc(h)}" ${selectedHost === h ? "selected" : ""}>${esc(h)}</option>`).join("")}
          </select>
          <div class="seg" role="group" aria-label="Khung thời gian">
            ${["1h", "6h", "24h"].map((w) => `<a class="${selectedWindow === w ? "active" : ""}" href="${esc(buildUrl({ mode: "system", host: selectedHost, window: w }))}">${w === "1h" ? "1 giờ" : w === "6h" ? "6 giờ" : "24 giờ"}</a>`).join("")}
          </div>
          <button type="button" class="btn btn-primary" id="nai-run-ai">${ICONS.spark} Phân tích bằng AI</button>
        `
        : `
          <a class="btn btn-ghost" href="${esc(data.urls.problems)}">← Problems</a>
          ${eventsList.length
            ? `<select id="nai-ev-sel" class="ev-select" aria-label="Chọn sự cố">
                 ${!selectedEventId ? '<option value="" disabled selected>Chọn sự cố…</option>' : ""}
                 ${eventsList.map((e) => `<option value="${esc(e.event_id)}" ${String(e.event_id) === String(selectedEventId) ? "selected" : ""}>#${esc(e.event_id)} · ${esc((e.hosts || []).join("/"))} · ${esc(e.name)}</option>`).join("")}
               </select>`
            : `<input type="text" id="nai-ev-input" placeholder="Nhập Event ID…" value="${esc(selectedEventId)}" style="width:130px">
               <button type="button" class="btn btn-ghost" id="nai-ev-go">Mở</button>`
          }
          ${selectedEventId ? `<button type="button" class="btn btn-primary" id="nai-run-ai">${ICONS.spark} Phân tích sự cố #${esc(selectedEventId)}</button>` : ""}
        `;

      let mainHtml = "";

      if (mode === "system") {
        const hostsHtml = ((live && live.hosts) || []).map((h) => {
          const c = h.card || { host: h.host, online: true };
          const isSel = selectedHost === c.host;
          const hIcon = c.pfsense ? ICONS.shield : c.host.includes("WIN") ? ICONS.pc : ICONS.server;
          const barRow = (lbl, val) => {
            if (val === null || val === undefined) return "";
            const cls = val >= 85 ? "danger" : val >= 65 ? "warn" : "";
            return `<div class="bar-row"><span class="bar-lbl">${esc(lbl)}</span><div class="bar-track"><div class="bar-fill ${cls}" style="width:${Math.min(100, Math.max(3, val))}%"></div></div><span class="bar-val">${esc(fmtNum(val, "%"))}</span></div>`;
          };
          const body = c.pfsense
            ? `<div class="pf-rows">
                 <div class="pf-row"><span>Cổng mạng</span><strong style="color:#4ade80">${esc(c.pfsense.interfaces_up)}/${esc(c.pfsense.interfaces_total)} hoạt động</strong></div>
                 <div class="pf-row"><span>Độ trễ ICMP</span><strong>${c.pfsense.latency_ms !== null ? esc(fmtNum(c.pfsense.latency_ms, "ms")) : "—"}</strong></div>
                 <div class="pf-row"><span>Lưu lượng</span><strong>${esc(c.pfsense.total_in_label || "—")} / ${esc(c.pfsense.total_out_label || "—")}</strong></div>
               </div>`
            : `<div class="bars">${barRow("CPU", c.cpu_pct)}${barRow("RAM", c.ram_pct)}${barRow(c.disk_label || "Ổ đĩa", c.disk_pct)}</div>`;
          const sub = c.pfsense
            ? `<span>Lỗi gói tin: <b>${esc(c.pfsense.errors_discards ?? 0)}</b></span><span>SNMP</span>`
            : c.http_ms !== null && c.http_ms !== undefined
            ? `<span>Phản hồi Web: <b>${esc(fmtNum(c.http_ms, "ms"))}</b></span><span>Agent</span>`
            : c.svc_total
            ? `<span>Dịch vụ: <b>${esc(c.svc_running)}/${esc(c.svc_total)}</b> chạy</span><span>Agent</span>`
            : `<span>Giám sát ổn định</span><span>${esc(c.proto || "Agent")}</span>`;
          return `
            <a class="host-card ${isSel ? "selected" : ""}" href="${esc(buildUrl({ mode: "system", host: isSel ? "" : c.host, window: selectedWindow }))}">
              <div class="host-top">
                <span class="host-name">${hIcon}${esc(c.host)}</span>
                <span class="host-state ${c.online ? "" : "down"}"><span class="dot"></span>${c.online ? "Online" : "Mất kết nối"}</span>
              </div>
              ${body}
              <div class="host-sub">${sub}</div>
            </a>`;
        }).join("");

        const activeEvs = (live && live.active_events) || [];
        const probStrip = activeEvs.length
          ? `<div class="problem-strip">
               <span class="pill pill-danger">${activeEvs.length} sự cố đang mở</span>
               <span>${esc(activeEvs[0].title_at_event || activeEvs[0].name || "")} (${esc((activeEvs[0].hosts || []).join(", "))})</span>
               ${activeEvs[0].eventid ? `<a class="btn-link" style="margin-left:auto" href="${esc(buildUrl({ mode: "incident", event_id: activeEvs[0].eventid }))}">Điều tra ngay →</a>` : ""}
             </div>`
          : "";

        function liveFallbackItems() {
          const items = [];
          for (const a of (live?.anomalies || []).slice(0, 3)) {
            items.push(`<div class="item-box sev-medium"><div class="item-top"><span class="pill pill-warn">Biến động (${esc(selectedWindow)})</span><span class="item-title">${esc(a.host)} · ${esc(a.metric)}</span></div><p class="item-text">Hiện tại ${esc(fmtNum(a.current, a.units))} (trung bình ${esc(fmtNum(a.avg, a.units))}, P95 ${esc(fmtNum(a.p95, a.units))}).</p></div>`);
          }
          for (const ev of (live?.recent_events || []).slice(0, 3)) {
            items.push(`<div class="item-box"><div class="item-top"><span class="pill pill-info">Sự kiện gần đây</span><span class="item-title">${esc(ev.title_at_event || ev.name || "")}</span></div><p class="item-text">${esc((ev.hosts || []).join(", "))}${ev.event_time ? " · " + esc(shortDate(ev.event_time)) : ""}</p></div>`);
          }
          if (!items.length) {
            const ts = live?.trend_stats || {};
            items.push(`<div class="item-box sev-ok"><div class="item-top"><span class="pill pill-ok">Giám sát Zabbix</span><span class="item-title">Đủ dữ liệu nền sẵn sàng phân tích</span></div><p class="item-text">Đã thu thập ${esc((live?.hosts || []).length)} thiết bị và ${esc(ts.ready_pairs || 0)}/${esc(ts.total_pairs || 0)} chuỗi dự báo sẵn sàng. Bấm <b>Phân tích bằng AI</b> để tạo báo cáo DeepSeek mới.</p></div>`);
          }
          return items.join("");
        }

        let subBody = "";
        if (aiSubtab === "recs") {
          subBody = aiData.recs.length
            ? aiData.recs.map((r) => {
                const [plbl, pcls, bcls] = PRIO_META[r.priority] || PRIO_META.medium;
                return `<div class="item-box ${bcls}">
                  <div class="item-top"><span class="pill ${pcls}">${esc(plbl)}</span>${r.reviewBadge ? `<span class="pill pill-warn">${esc(r.reviewBadge)}</span>` : ""}<span class="item-meta">${esc(r.target)}</span></div>
                  <div class="item-title">${esc(r.title)}</div>
                  ${r.detail ? `<p class="item-text">${esc(r.detail)}</p>` : ""}
                  ${itemReviewHtml(r)}
                  ${refsHtml(r.refs, r.title)}
                </div>`;
              }).join("")
            : `<div class="item-box"><p class="item-text">Chưa có khuyến nghị từ AI cho ảnh chụp này — bấm <b>Phân tích bằng AI</b> để DeepSeek đánh giá và đề xuất hành động cụ thể.</p></div>`;
        } else if (aiSubtab === "forecast") {
          const ts = live?.trend_stats || {};
          subBody = aiData.forecastNote
            ? `<div class="item-box sev-ok"><p class="item-text">${esc(aiData.forecastNote).replace(/\n/g, "<br>")}</p></div>` +
              (aiData.forecastHighlights || []).map((hl) => `<div class="item-box"><div class="item-title">${esc(hl.host)} · ${esc(hl.metric)}</div><p class="item-text">${esc(hl.interpretation)}</p>${refsHtml(hl.refs)}</div>`).join("")
            : `<div class="item-box"><div class="item-title">Thống kê dự báo hiện có (${esc(ts.ready_pairs || 0)}/${esc(ts.total_pairs || 0)} chuỗi đủ điều kiện)</div><p class="item-text">Đối chứng MAE trên lịch sử 1 giờ gần nhất (${esc(ts.matched_pairs_total || 0)} cặp mẫu): dự báo tốt hơn giữ nguyên ở ${esc(ts.better_than_hold || 0)} chuỗi, kém hơn ở ${esc(ts.worse_than_hold || 0)} chuỗi, bằng nhau ở ${esc(ts.equal_to_hold || 0)} chuỗi${ts.out_of_domain_count ? `, có ${esc(ts.out_of_domain_count)} chuỗi từng có mẫu dự báo ngoài miền` : ""}. Chọn từng chỉ số ở biểu đồ bên phải hoặc mở mục Đối chứng độ chính xác.</p></div>`;
        } else {
          subBody = aiData.findings.length
            ? aiData.findings.map((f) => `<div class="item-box ${f.sev}">
                <div class="item-top"><span class="pill pill-info">${esc(f.tag)}</span>${f.reviewBadge ? `<span class="pill pill-warn">${esc(f.reviewBadge)}</span>` : ""}<span class="item-title">${esc(f.title)}</span></div>
                <p class="item-text">${esc(f.text)}</p>
                ${itemReviewHtml(f)}
                ${refsHtml(f.refs, f.title)}
              </div>`).join("")
            : liveFallbackItems();
        }

        const chartHosts = [...new Set(chartSeries.map((s) => s.host))];
        const curS = chartSeries.find((s) => s.id === selectedSeriesId) || chartSeries[0];
        const curHost = curS ? curS.host : (chartHosts[0] || "");
        const hostSeries = chartSeries.filter((s) => s.host === curHost);
        const latestValidId = page.latest_valid_run_id;
        const latestValidHref = data.urls.latest_valid || "";
        const sysStatusBanner = isFailedRun
          ? `<div class="stale-chip stale-danger">
               <span><b>Phân tích AI chưa đạt kiểm chứng.</b> Dữ liệu giám sát vẫn khả dụng và hệ thống đang hiển thị tổng hợp tự động từ Zabbix.</span>
               <span style="display:inline-flex;gap:10px;align-items:center;flex-wrap:wrap">
                 ${latestValidId && latestValidHref ? `<a href="${esc(latestValidHref)}">Xem báo cáo hợp lệ gần nhất (#${esc(latestValidId)})</a>` : ""}
                 <button type="button" class="btn-link" data-open="val-err" style="color:#fecaca">Xem chi tiết lỗi →</button>
               </span>
             </div>`
          : isPartialRun
          ? `<div class="stale-chip">
               <span><b>Một số nhận định cần đối chiếu.</b> Hệ thống giữ lại ${esc(displayReview?.kept_valid_count ?? aiData.findings.length)} mục độc lập hợp lệ${displayReview?.removed_count ? ` và đã loại bỏ ${esc(displayReview.removed_count)} mục chưa khớp bằng chứng` : ""}. Báo cáo này chưa đạt kiểm chứng toàn phần.</span>
               <span style="display:inline-flex;gap:10px;align-items:center;flex-wrap:wrap">
                 ${latestValidId && latestValidHref ? `<a href="${esc(latestValidHref)}">Xem báo cáo hợp lệ gần nhất (#${esc(latestValidId)})</a>` : ""}
                 <button type="button" class="btn-link" data-open="val-err">Xem chi tiết đối chiếu →</button>
               </span>
             </div>`
          : (attemptNotSaved && report && report.usable)
          ? `<div class="stale-chip">
               <span><b>Lượt yêu cầu vừa rồi chưa tạo báo cáo mới</b> (xem thông báo phía trên). Nội dung bên dưới là báo cáo AI đã lưu trước đó (#${esc(report.run_id)} · ${esc(shortDate(report.analyzed_at))}).</span>
             </div>`
          : (!report && !isFailedRun)
          ? `<div class="stale-chip" style="border-color:rgba(56,189,248,.35);background:rgba(56,189,248,.10);color:#bae6fd">
               <span>Chưa có báo cáo AI cho phạm vi <b>${esc(selectedHost || "Toàn hệ thống")} (${esc(selectedWindow === "24h" ? "24 giờ" : selectedWindow === "6h" ? "6 giờ" : "1 giờ")})</b> — bấm <b>Phân tích bằng AI</b> hoặc mở <b>Đối chiếu &amp; Lịch sử</b> để xem các phạm vi khác.</span>
             </div>`
          : (freshness.is_stale || page.viewing_old_run)
          ? `<div class="stale-chip ${freshness.severity === "danger" ? "stale-danger" : ""}">
               <span>${freshness.reasons?.length ? esc(freshness.reasons[0]) : `Đang xem báo cáo lịch sử #${esc(report?.run_id)} (${esc(shortDate(report?.analyzed_at))})`} — bấm <b>Phân tích bằng AI</b> để tạo báo cáo theo dữ liệu hiện tại.</span>
               ${page.viewing_old_run && data.urls.latest ? `<a href="${esc(data.urls.latest)}">← Về báo cáo mới nhất</a>` : ""}
             </div>`
          : "";
        const aiTimeMeta = report && report.usable
          ? `Phân tích lúc ${esc(shortDate(report.analyzed_at))}`
          : isPartialRun && report
          ? `Phân tích lúc ${esc(shortDate(report.analyzed_at))} · Cần đối chiếu`
          : isFailedRun && report
          ? `Yêu cầu lúc ${esc(shortDate(report.analyzed_at))} · Chưa đạt kiểm chứng`
          : `Cập nhật ${esc((live && live.collected_at) || "")}`;

        const hostList = (live && live.hosts) || [];
        const isSingleHost = hostList.length === 1 && Boolean(selectedHost);
        let singleScopeHtml = "";
        if (isSingleHost) {
          const h0 = hostList[0];
          const qc = (h0.quality_counts && h0.quality_counts.measurement_issues) || {};
          const noDataCnt = qc.no_data || 0;
          const unsupCnt = qc.unsupported || 0;
          const issueTxt = (noDataCnt || unsupCnt)
            ? `${noDataCnt ? noDataCnt + " chưa có dữ liệu" : ""}${noDataCnt && unsupCnt ? " · " : ""}${unsupCnt ? unsupCnt + " không hỗ trợ" : ""}`
            : "Đầy đủ mẫu đo";
          const ts = live?.trend_stats || {};
          const evTotal = live?.event_statistics?.total_event_occurrences_in_window ?? live?.recent_events_count ?? 0;
          const winLbl = selectedWindow === "24h" ? "24 giờ" : selectedWindow === "6h" ? "6 giờ" : "1 giờ";
          const reportScopeTxt = (report && report.usable)
            ? (page.report_matches_scope ? `Báo cáo AI #${esc(report.run_id)} khớp phạm vi` : `Đang xem báo cáo AI #${esc(report.run_id)} (khác phạm vi)`)
            : "Chưa có báo cáo AI riêng cho phạm vi này";
          singleScopeHtml = `
            <div class="scope-strip">
              <div class="host-top">
                <span class="host-name">Phạm vi phân tích: ${esc(selectedHost)} · ${esc(winLbl)}</span>
                <a class="btn-link" href="${esc(buildUrl({ mode: "system", host: "", window: selectedWindow }))}">Xem toàn hệ thống →</a>
              </div>
              <div class="scope-grid">
                <div class="scope-kpi"><span>Sự cố đang mở</span><strong>${esc(live?.active_count ?? 0)}</strong></div>
                <div class="scope-kpi"><span>Sự kiện (${esc(winLbl)})</span><strong>${esc(evTotal)}</strong></div>
                <div class="scope-kpi"><span>Dự báo sẵn sàng</span><strong>${esc(ts.ready_pairs ?? 0)}/${esc(ts.total_pairs ?? 0)} chuỗi</strong></div>
                <div class="scope-kpi"><span>Chất lượng dữ liệu</span><strong>${esc(issueTxt)}</strong></div>
              </div>
              <div class="host-sub"><span>Dữ liệu trực tiếp cập nhật: <b>${esc(live?.collected_at || "—")}</b></span><span>${reportScopeTxt}</span></div>
            </div>`;
        }

        mainHtml = `
          <div class="host-grid ${isSingleHost ? "host-single" : ""}">${hostsHtml}${singleScopeHtml}</div>
          ${probStrip}
          <div class="workspace">
            <section class="card card-ai">
              <div class="card-head">
                <div class="card-title">${ICONS.spark} Kết luận của AI <span class="pill ${aiData.badge[1]}">${esc(aiData.badge[0])}</span></div>
                <span class="card-sub">${aiTimeMeta}</span>
              </div>
              ${sysStatusBanner}
              <h3 class="ai-headline">${esc(aiData.headline)}</h3>
              ${aiData.summary ? `<p class="ai-summary">${esc(aiData.summary)}</p>` : ""}
              <div class="subtabs">
                <button type="button" class="subtab ${aiSubtab === "findings" ? "active" : ""}" data-sub="findings">Phát hiện chính (${aiData.findings.length})</button>
                <button type="button" class="subtab ${aiSubtab === "recs" ? "active" : ""}" data-sub="recs">Khuyến nghị (${aiData.recs.length})</button>
                <button type="button" class="subtab ${aiSubtab === "forecast" ? "active" : ""}" data-sub="forecast">Diễn giải dự báo</button>
              </div>
              <div class="list-scroll">${subBody}</div>
              <div class="card-foot">
                <span>Dữ liệu trực tiếp: ${esc((live && live.collected_at) || "—")}</span>
                <button type="button" class="btn-link" data-open="full-ai">Mở toàn bộ báo cáo →</button>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div class="card-title">${ICONS.pulse} Xu hướng &amp; Dự báo</div>
                <div class="chart-controls">
                  <select id="nai-ch-host">${chartHosts.map((h) => `<option value="${esc(h)}" ${h === curHost ? "selected" : ""}>${esc(h)}</option>`).join("")}</select>
                  <select id="nai-ch-metric">${hostSeries.map((s) => `<option value="${esc(s.id)}" ${s.id === selectedSeriesId ? "selected" : ""}>${esc(s.label)}</option>`).join("")}</select>
                </div>
              </div>
              <div class="chart-wrap" id="nai-chart-svg"></div>
              <div class="chart-kpis" id="nai-chart-kpis"></div>
              <div class="card-foot">
                <span>Nét liền: Thực tế · Vùng phải: Dự báo tách trục</span>
                <button type="button" class="btn-link" data-open="tech">Đối chứng độ chính xác →</button>
              </div>
            </section>
          </div>`;
      } else {
        if (!live || !live.event_id) {
          if (report && report.usable) {
            mainHtml = `
              <section class="card card-ai">
                <div class="card-head">
                  <div class="card-title">${ICONS.spark} Kết luận điều tra của AI (Báo cáo #${esc(report.run_id)}) <span class="pill ${aiData.badge[1]}" title="${esc(aiData.badgeReason || "")}">${esc(aiData.badge[0])}</span></div>
                  <span class="card-sub">Phân tích lúc ${esc(shortDate(report.analyzed_at))}</span>
                </div>
                <div class="stale-chip"><span>Đang xem báo cáo AI đã lưu (tạm thời chưa tải được dữ liệu trực tiếp cho sự cố #${esc(report.event_id || selectedEventId)}).</span>${data.urls.latest ? `<a href="${esc(data.urls.latest)}">← Về danh sách sự cố</a>` : ""}</div>
                <h3 class="ai-headline">${esc(aiData.headline)}</h3>
                ${aiData.summary ? `<p class="ai-summary">${esc(aiData.summary)}</p>` : ""}
                <div class="list-scroll">
                  ${aiData.findings.map((f) => `<div class="item-box ${f.sev}"><div class="item-top"><span class="pill pill-info">${esc(f.tag)}</span><span class="item-title">${esc(f.title)}</span></div><p class="item-text">${esc(f.text)}</p>${refsHtml(f.refs)}</div>`).join("")}
                </div>
                <div class="card-foot">
                  <span>Bấm mã <code>E001</code> để xem dữ kiện gốc &amp; mở trực tiếp trên Zabbix</span>
                  <button type="button" class="btn-link" data-open="full-ai">Mở toàn bộ báo cáo →</button>
                </div>
              </section>`;
          } else {
            mainHtml = `<section class="card" style="padding:40px;text-align:center">
              <h3 class="ai-headline">Chọn một sự cố để AI điều tra</h3>
              <p class="ai-summary">Chọn sự kiện ở thanh trên hoặc bấm <b>Phân tích sự cố bằng AI</b> trực tiếp từ <b>Monitoring → Problems / History</b>.</p>
            </section>`;
          }
        } else {
          const tk = live.timeline_kpis || {};
          const closure = live.closure_info || {};
          const eff = live.response_effectiveness || {};
          const effKey = (structured && structured.response_effectiveness?.verdict) || eff.status || "no_response_action";
          const effDefault = EFF_META[effKey] || EFF_META.insufficient_data;
          const effText = eff.short_label || effDefault[0];
          const effCls = effDefault[1];
          const tl = tk.timeline || [];
          const priorSteps = tl.filter((x) => x.phase === "before_incident");
          const activeSteps = tl.filter((x) => x.phase !== "before_incident");

          let subBody = "";
          if (aiSubtab === "recs") {
            subBody = aiData.recs.length
              ? aiData.recs.map((r) => {
                  const [plbl, pcls, bcls] = PRIO_META[r.priority] || PRIO_META.medium;
                  return `<div class="item-box ${bcls}">
                    <div class="item-top"><span class="pill ${pcls}">${esc(plbl)}</span><span class="item-meta">${esc(r.target)}</span></div>
                    <div class="item-title">${esc(r.title)}</div>
                    ${r.detail ? `<p class="item-text">${esc(r.detail)}</p>` : ""}
                    ${refsHtml(r.refs, r.title)}
                  </div>`;
                }).join("")
              : `<div class="item-box"><p class="item-text">Chưa có đề xuất — bấm <b>Phân tích sự cố</b> để nhận kế hoạch 3 bước từ DeepSeek.</p></div>`;
          } else if (aiSubtab === "metrics") {
            const ms = live.metrics || [];
            subBody = ms.length
              ? `<div class="tbl-wrap"><table class="tbl">
                   <thead><tr><th>Chỉ số</th><th>Trước sự cố</th><th>Đỉnh sự cố</th><th>Hậu kiểm</th></tr></thead>
                   <tbody>${ms.map((m) => `<tr><td>${esc(m.name)}</td><td>${esc(fmtNum(m.before_last, m.units))}</td><td><b>${esc(fmtNum(m.from_max, m.units))}</b></td><td>${esc(fmtNum(m.after_last, m.units))}</td></tr>`).join("")}</tbody>
                 </table></div>`
              : `<div class="item-box"><p class="item-text">Không có chuỗi chỉ số số học đi kèm sự kiện này.</p></div>`;
          } else {
            subBody = aiData.findings.length
              ? aiData.findings.map((f) => `<div class="item-box ${f.sev}">
                  <div class="item-top"><span class="pill pill-info">${esc(f.tag)}</span>${f.reviewBadge ? `<span class="pill pill-warn">${esc(f.reviewBadge)}</span>` : ""}<span class="item-title">${esc(f.title)}</span></div>
                  <p class="item-text">${esc(f.text)}</p>
                  ${itemReviewHtml(f)}
                  ${refsHtml(f.refs, f.title)}
                </div>`).join("")
              : `<div class="item-box"><p class="item-text">${esc(live.prose_summary || "")}</p></div>`;
          }

          const renderStep = (st, isPrior = false) => `
            <div class="step step-${esc(isPrior ? "prior" : st.kind)}">
              <span class="step-dot"></span>
              <div class="step-head"><span class="step-time">${esc(st.time_vn)}</span><span class="step-title">${esc(st.title)}</span></div>
              <div class="step-detail">${esc(st.short_detail || st.detail)}</div>
            </div>`;

          mainHtml = `
            <section class="inc-banner">
              <div class="inc-id-col">
                <div class="inc-badges">
                  <span class="pill ${live.severity_num >= 4 ? "pill-danger" : "pill-warn"}">${esc(live.severity)}</span>
                  <span class="pill ${live.is_open ? "pill-danger" : "pill-ok"}">${live.is_open ? "Đang mở" : "Đã đóng"}</span>
                  ${closure.closed_how_label ? `<span class="pill pill-info">${esc(closure.closed_how_label)}</span>` : ""}
                  <span class="card-sub">#${esc(live.event_id)} · ${esc(live.host)} · ${esc(live.opened_at)}</span>
                </div>
                <h3 class="inc-title">${esc(live.name)}</h3>
              </div>
              <div class="inc-kpi-row">
                <div class="inc-kpi"><span>Thời lượng</span><strong>${esc(fmtSec(tk.duration_seconds ?? live.duration_seconds))}</strong></div>
                <div class="inc-kpi"><span>Phản ứng sau</span><strong style="color:#2dd4bf">${esc(fmtSec(tk.reaction_seconds))}</strong></div>
                <div class="inc-kpi"><span>Đóng sau chặn</span><strong>${esc(fmtSec(tk.response_to_close_seconds))}</strong></div>
                <div class="inc-kpi"><span>Phản ứng tự động</span><span class="pill ${effCls}" style="margin-top:2px">${esc(effText)}</span></div>
              </div>
            </section>

            <div class="workspace workspace-inc">
              <section class="card card-ai">
                <div class="card-head">
                  <div class="card-title">${ICONS.spark} Kết luận điều tra của AI <span class="pill ${aiData.badge[1]}" title="${esc(aiData.badgeReason || "")}">${esc(aiData.badge[0])}</span></div>
                  <span class="card-sub">${report && report.usable ? `Phân tích lúc ${esc(shortDate(report.analyzed_at))}` : isPartialRun && report ? `Phân tích lúc ${esc(shortDate(report.analyzed_at))} · Cần đối chiếu` : isFailedRun && report ? `Yêu cầu lúc ${esc(shortDate(report.analyzed_at))} · Chưa đạt kiểm chứng` : "Chưa gọi AI"}</span>
                </div>
                ${aiData.badgeReason ? `<p class="action-note">${esc(aiData.badgeReason)}</p>` : ""}
                ${isFailedRun
                  ? `<div class="stale-chip stale-danger"><span><b>Phân tích AI chưa đạt kiểm chứng.</b> Dữ liệu sự cố và diễn biến từ Zabbix vẫn hiển thị đầy đủ.</span><span style="display:inline-flex;gap:10px;align-items:center;flex-wrap:wrap">${page.latest_valid_run_id && data.urls.latest_valid ? `<a href="${esc(data.urls.latest_valid)}">Xem báo cáo hợp lệ gần nhất (#${esc(page.latest_valid_run_id)})</a>` : ""}<button type="button" class="btn-link" data-open="val-err" style="color:#fecaca">Xem chi tiết lỗi →</button></span></div>`
                  : isPartialRun
                  ? `<div class="stale-chip"><span><b>Một số nhận định cần đối chiếu.</b> Các mục độc lập hợp lệ vẫn hiển thị; ${esc(displayReview?.removed_count || 0)} mục chưa khớp bằng chứng đã bị loại bỏ.</span><span style="display:inline-flex;gap:10px;align-items:center;flex-wrap:wrap">${page.latest_valid_run_id && data.urls.latest_valid ? `<a href="${esc(data.urls.latest_valid)}">Xem báo cáo hợp lệ gần nhất (#${esc(page.latest_valid_run_id)})</a>` : ""}<button type="button" class="btn-link" data-open="val-err">Xem chi tiết đối chiếu →</button></span></div>`
                  : (attemptNotSaved && report && report.usable)
                  ? `<div class="stale-chip"><span><b>Lượt yêu cầu vừa rồi chưa tạo báo cáo mới</b> (xem thông báo phía trên). Nội dung bên dưới là báo cáo AI đã lưu trước đó (#${esc(report.run_id)} · ${esc(shortDate(report.analyzed_at))}).</span></div>`
                  : (freshness.is_stale || page.viewing_old_run)
                  ? `<div class="stale-chip ${freshness.severity === "danger" ? "stale-danger" : ""}"><span>${freshness.reasons?.length ? esc(freshness.reasons[0]) : "Báo cáo này được tạo trước khi cập nhật"} — bấm <b>Phân tích sự cố #${esc(live.event_id)}</b> để làm mới.</span>${page.viewing_old_run && data.urls.latest ? `<a href="${esc(data.urls.latest)}">← Về báo cáo mới nhất</a>` : ""}</div>`
                  : ""}
                <h3 class="ai-headline">${esc(aiData.headline)}</h3>
                ${aiData.summary ? `<p class="ai-summary">${esc(aiData.summary)}</p>` : ""}
                <div class="subtabs">
                  <button type="button" class="subtab ${aiSubtab === "findings" ? "active" : ""}" data-sub="findings">Nguyên nhân &amp; Phân tích (${aiData.findings.length})</button>
                  <button type="button" class="subtab ${aiSubtab === "recs" ? "active" : ""}" data-sub="recs">Hướng xử lý (${aiData.recs.length})</button>
                  <button type="button" class="subtab ${aiSubtab === "metrics" ? "active" : ""}" data-sub="metrics">Chỉ số đo (${(live.metrics || []).length})</button>
                </div>
                <div class="list-scroll">${subBody}</div>
                <div class="card-foot">
                  <span>Bấm mã <code>E001</code> để xem dữ kiện gốc</span>
                  <button type="button" class="btn-link" data-open="full-ai">Mở toàn bộ báo cáo →</button>
                </div>
              </section>

              <section class="card">
                <div class="card-head">
                  <div class="card-title">${ICONS.clock} Diễn biến sự cố &amp; Phản ứng</div>
                  <span class="card-sub">UTC+7</span>
                </div>
                <div class="list-scroll">
                  ${priorSteps.length
                    ? `<button type="button" class="prior-toggle" id="nai-prior-btn">${showPriorSteps ? "▾" : "▸"} Trước sự cố này có ${priorSteps.length} thao tác ở đợt Cấp 2 liền trước (${showPriorSteps ? "ẩn bớt" : "bấm xem"})</button>
                       ${showPriorSteps ? `<div class="stepper" style="opacity:.78">${priorSteps.map((s) => renderStep(s, true)).join("")}</div>` : ""}`
                    : ""}
                  <div class="stepper">${activeSteps.map((s) => renderStep(s, false)).join("")}</div>
                </div>
                <div class="card-foot">
                  <span>${(live.related_events || []).length} sự kiện gần thời điểm này</span>
                  <button type="button" class="btn-link" data-open="ledger">Chi tiết xử lý &amp; sự kiện liên quan →</button>
                </div>
              </section>
            </div>`;
        }
      }

      app.innerHTML = `
        <div class="topbar">
          <div class="bar-left">
            <div class="mode-tabs" role="tablist">
              <a class="mode-tab ${mode === "system" ? "active" : ""}" href="${esc(data.urls.system)}">${ICONS.server} Hệ thống</a>
              <a class="mode-tab ${mode === "incident" ? "active" : ""}" href="${esc(data.urls.incident)}">${ICONS.shield} Sự cố</a>
            </div>
            <button type="button" class="btn btn-ghost" data-open="tech">${ICONS.sliders} Đối chiếu &amp; Lịch sử</button>
          </div>
          <div class="bar-right">${rightControls}</div>
        </div>
        ${toastInfo ? `<div class="toast toast-${toastInfo[0]}"><span>${esc(toastInfo[1])}</span></div>` : ""}
        ${mainHtml}
        <dialog id="nai-modal" class="modal">
          <div class="modal-head">
            <h3 id="nai-m-title">Chi tiết</h3>
            <button type="button" class="modal-close" data-close aria-label="Đóng">✕</button>
          </div>
          <div class="modal-body" id="nai-m-body"></div>
        </dialog>
      `;

      shadow.getElementById("nai-host-sel")?.addEventListener("change", (e) => {
        shadow.getElementById("nai-modal")?.close();
        window.location.href = buildUrl({ mode: "system", host: e.target.value, window: selectedWindow });
      });
      shadow.getElementById("nai-ev-sel")?.addEventListener("change", (e) => {
        shadow.getElementById("nai-modal")?.close();
        if (e.target.value) window.location.href = buildUrl({ mode: "incident", event_id: e.target.value });
      });
      shadow.getElementById("nai-ev-go")?.addEventListener("click", () => {
        const val = (shadow.getElementById("nai-ev-input")?.value || "").trim();
        if (/^[1-9][0-9]*$/.test(val)) window.location.href = buildUrl({ mode: "incident", event_id: val });
      });
      shadow.getElementById("nai-run-ai")?.addEventListener("click", (e) => {
        if (isSubmitting) return;
        isSubmitting = true;
        const btn = e.currentTarget;
        btn.disabled = true;
        btn.textContent = "Đang chuẩn bị…";
        submitNativeForm("securitylab.ai.prepare", {
          [data.csrf_name]: data.csrf_prepare,
          mode,
          host: mode === "system" ? selectedHost : "",
          window: mode === "system" ? selectedWindow : "1h",
          event_id: mode === "incident" ? selectedEventId : "",
        });
      });
      shadow.querySelectorAll("[data-sub]").forEach((b) => {
        b.addEventListener("click", () => { aiSubtab = b.dataset.sub; render(); });
      });
      shadow.getElementById("nai-prior-btn")?.addEventListener("click", () => {
        showPriorSteps = !showPriorSteps;
        render();
      });
      shadow.getElementById("nai-ch-host")?.addEventListener("change", (e) => {
        const first = chartSeries.find((s) => s.host === e.target.value && (s.label === "RAM" || s.label === "CPU")) || chartSeries.find((s) => s.host === e.target.value);
        if (first) { selectedSeriesId = first.id; render(); }
      });
      shadow.getElementById("nai-ch-metric")?.addEventListener("change", (e) => {
        selectedSeriesId = e.target.value;
        renderForecastSvg();
      });

      if (mode === "system") renderForecastSvg();
    }

    app.addEventListener("click", (e) => {
      if (e.target.closest("[data-close]")) {
        shadow.getElementById("nai-modal")?.close();
        return;
      }
      const refsAllBtn = e.target.closest("[data-refs-all]");
      if (refsAllBtn) {
        const list = (refsAllBtn.dataset.refsAll || "").split(",").map((x) => x.trim()).filter(Boolean);
        const heading = refsAllBtn.dataset.refsTitle || "Danh sách bằng chứng liên quan";
        openModal(
          `Toàn bộ bằng chứng (${list.length} mã)`,
          `<p style="margin:0;color:var(--dim)">Mục: <b>${esc(heading)}</b></p>
           ${list.map((ref) => {
             const item = evLookup[ref] || { ref, label: "Bằng chứng lưu trữ", detail: "", zabbix_links: [] };
             const kv = KIND_VI[item.kind] || "Dữ kiện giám sát";
             const lks = (item.zabbix_links || [])
               .map((lk) => `<a class="btn btn-ghost" style="height:28px;font-size:12px;padding:0 10px" href="${esc(lk.url)}" target="_blank" rel="noopener">${esc(lk.label)} ↗</a>`)
               .join("");
             return `<div class="item-box">
               <div class="item-top"><span class="pill pill-info">${esc(ref)}</span>${item.host ? `<span class="item-meta">${esc(item.host)}</span>` : ""}<span class="card-sub">${esc(kv)}</span></div>
               <div class="item-title">${esc(item.label)}</div>
               ${item.detail ? `<p class="item-text">${esc(item.detail)}</p>` : ""}
               ${lks ? `<div class="zbx-links">${lks}</div>` : ""}
             </div>`;
           }).join("")}
           ${data.urls.proof ? `<div><a class="btn btn-primary" href="${esc(data.urls.proof)}">Mở hồ sơ kiểm chứng đầy đủ →</a></div>` : ""}`
        );
        return;
      }
      const refBtn = e.target.closest("[data-ref]");
      if (refBtn) {
        const ref = refBtn.dataset.ref;
        const item = evLookup[ref] || { ref, label: "Bằng chứng lưu trữ", detail: "Mở hồ sơ bằng chứng để xem chi tiết.", zabbix_links: [] };
        const kindVi = KIND_VI[item.kind] || "Dữ kiện giám sát";
        const zbxLinks = (item.zabbix_links || [])
          .map((lk) => `<a class="btn btn-primary" href="${esc(lk.url)}" target="_blank" rel="noopener">${esc(lk.label)} ↗</a>`)
          .join("");
        openModal(
          `Bằng chứng ${item.ref}`,
          `<p style="margin:0;color:var(--dim)">${item.host ? "Thiết bị: <b>" + esc(item.host) + "</b> · " : ""}${esc(kindVi)}</p>
           <div class="item-box"><div class="item-title">${esc(item.label)}</div><p class="item-text">${esc(item.detail)}</p></div>
           <div class="zbx-links">
             ${zbxLinks}
             ${data.urls.proof ? `<a class="btn btn-ghost" href="${esc(data.urls.proof)}#nai-source-${esc(ref)}">Mở hồ sơ kiểm chứng đầy đủ →</a>` : ""}
           </div>`
        );
        return;
      }
      const op = e.target.closest("[data-open]")?.dataset.open;
      if (!op) return;
      if (op === "full-ai") {
        openModal(
          report ? `Báo cáo phân tích AI #${report.run_id}${isPartialRun ? " (Một số nhận định cần đối chiếu)" : ""}` : "Tổng hợp tự động",
          `${isPartialRun ? `<div class="stale-chip"><span>Bản đầy đủ này chỉ hiển thị các mục đã qua lớp lọc an toàn; ${esc(displayReview?.removed_count || 0)} mục không khớp dữ liệu Zabbix đã bị loại bỏ.</span></div>` : ""}
           <div class="item-box"><div class="item-title">${esc(aiData.headline)}</div><p class="item-text">${esc(aiData.summary)}</p></div>
           ${aiData.findings.map((f) => `<div class="item-box ${f.sev}"><div class="item-top"><span class="pill pill-info">${esc(f.tag)}</span>${f.reviewBadge ? `<span class="pill pill-warn">${esc(f.reviewBadge)}</span>` : ""}<span class="item-title">${esc(f.title)}</span></div><p class="item-text">${esc(f.text)}</p>${itemReviewHtml(f)}${refsHtml(f.refs)}</div>`).join("")}
           ${aiData.forecastNote ? `<h4 style="margin:6px 0 0">Diễn giải xu hướng &amp; dự báo</h4><div class="item-box sev-ok"><p class="item-text">${esc(aiData.forecastNote).replace(/\n/g, "<br>")}</p></div>${(aiData.forecastHighlights || []).map((hl) => `<div class="item-box"><div class="item-title">${esc(hl.host)} · ${esc(hl.metric)}</div><p class="item-text">${esc(hl.interpretation)}</p>${refsHtml(hl.refs)}</div>`).join("")}` : ""}
           ${aiData.recs.length ? `<h4 style="margin:6px 0 0">Khuyến nghị &amp; Hướng xử lý</h4>` + aiData.recs.map((r) => `<div class="item-box"><div class="item-top">${r.reviewBadge ? `<span class="pill pill-warn">${esc(r.reviewBadge)}</span>` : ""}<span class="item-title">${esc(r.target)} · ${esc(r.title)}</span></div>${r.detail ? `<p class="item-text">${esc(r.detail)}</p>` : ""}${itemReviewHtml(r)}${refsHtml(r.refs)}</div>`).join("") : ""}
           ${(aiData.limitations || []).length ? `<h4 style="margin:6px 0 0">Giới hạn dữ liệu</h4><ul style="margin:0;padding-left:18px;color:var(--dim)">${aiData.limitations.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}`
        );
      } else if (op === "ledger" && live) {
        const acts = live.v3_actions || [];
        const rels = live.related_events || [];
        openModal(
          `Lịch sử phản ứng & Sự kiện liên quan (#${live.event_id})`,
          `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Mã</th><th>Phân loại</th><th>Biện pháp</th><th>Kết quả</th><th>Thời điểm</th></tr></thead><tbody>
           ${acts.map((a) => `<tr><td><code>${esc(a.action_id)}</code></td><td>${esc(a.type_label || "")}</td><td>${esc(a.measure_label || a.measure)}${a.subject ? "<br><small style='color:var(--dim)'>" + esc(a.subject) + "</small>" : ""}</td><td>${esc(a.exec_status_label || "")} · ${esc(a.verify_status_label || "")}</td><td>${esc(a.executed_at_vn || "")}</td></tr>`).join("")}
           </tbody></table></div>
           ${rels.length ? `<h4 style="margin:6px 0 0">Sự kiện gần thời điểm (±30 phút)</h4><div class="tbl-wrap"><table class="tbl"><tbody>${rels.map((r) => `<tr><td><a href="${esc(buildUrl({ mode: "incident", event_id: r.event_id }))}">#${esc(r.event_id)}</a></td><td>${esc(r.at)}</td><td>${esc(r.name)}</td></tr>`).join("")}</tbody></table></div>` : ""}`
        );
      } else if (op === "val-err") {
        const errMsg = (report && report.validation_error) || (displayReview && displayReview.block_reason) || "Phản hồi AI không vượt qua quy tắc kiểm chứng cấu trúc/bằng chứng.";
        const issues = (report && report.validation_issues) || [];
        const qItems = (displayReview && displayReview.quarantined_items) || [];
        const rItems = (displayReview && displayReview.review_items) || [];
        openModal(
          `${isPartialRun ? "Chi tiết đối chiếu" : "Chi tiết kiểm chứng"}${report ? " · Lượt #" + report.run_id : ""}`,
          `<div class="item-box ${isPartialRun ? "sev-medium" : "sev-high"}"><div class="item-title">${isPartialRun ? "Trạng thái lọc hiển thị một phần (chưa đạt PASSED toàn phần)" : "Lý do từ chối phản hồi AI"}</div><p class="item-text">${esc(errMsg)}</p></div>
           ${qItems.length ? `<h4 style="margin:6px 0 0">Các mục đã loại bỏ khỏi phần trình bày (${qItems.length})</h4><div class="tbl-wrap"><table class="tbl"><thead><tr><th>Mục</th><th>Lý do &amp; Theo Zabbix</th></tr></thead><tbody>${qItems.map((qi) => `<tr><td><b>${esc(qi.section || "")}</b></td><td>${esc(qi.reason || "")}${qi.zabbix_fact ? `<br><small style="color:#93c5fd"><b>Theo Zabbix:</b> ${esc(qi.zabbix_fact)}</small>` : ""}${qi.refs?.length ? refsHtml(qi.refs) : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
           ${rItems.length ? `<h4 style="margin:6px 0 0">Các mục gắn nhãn Cần đối chiếu (${rItems.length})</h4><div class="tbl-wrap"><table class="tbl"><thead><tr><th>Mục</th><th>Lý do &amp; Theo Zabbix</th></tr></thead><tbody>${rItems.map((ri) => `<tr><td><b>${esc(ri.section || "")}</b></td><td>${esc(ri.reason || "")}${ri.zabbix_fact ? `<br><small style="color:#93c5fd"><b>Theo Zabbix:</b> ${esc(ri.zabbix_fact)}</small>` : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
           ${issues.length ? `<h4 style="margin:6px 0 0">Chi tiết kiểm chứng kỹ thuật (${issues.length})</h4><div class="tbl-wrap"><table class="tbl"><thead><tr><th>Loại</th><th>Trường</th><th>Chi tiết</th></tr></thead><tbody>${issues.map((it) => `<tr><td><code>${esc(it.category || "")}</code></td><td><code>${esc(it.field || "")}</code></td><td>${esc(it.message || "")}</td></tr>`).join("")}</tbody></table></div>` : ""}
           <div class="zbx-links">
             ${page.latest_valid_run_id && data.urls.latest_valid ? `<a class="btn btn-primary" href="${esc(data.urls.latest_valid)}">Xem báo cáo AI hợp lệ gần nhất (#${esc(page.latest_valid_run_id)})</a>` : ""}
             ${data.urls.proof ? `<a class="btn btn-ghost" href="${esc(data.urls.proof)}">Mở hồ sơ kiểm chứng gốc →</a>` : ""}
           </div>`
        );
      } else if (op === "tech") {
        const bud = page.budget || {};
        const trRows = allTrend.slice(0, 14);
        const allHist = page.history || [];
        const validHistory = allHist.filter((r) => (r.validation === "PASSED" && r.recheck === "PASSED") || r.display_mode === "partial");
        const latestFailed = allHist.length && (allHist[0].validation !== "PASSED" || allHist[0].recheck !== "PASSED") ? allHist[0] : null;
        const normOps = (report && report.normalization_applied) || [];
        const maeUnit = (u) => (u === "%" ? "điểm %" : u || "");
        openModal(
          "Đối chiếu kỹ thuật & Các báo cáo AI đã lưu",
          `<div class="chart-kpis">
             <div class="mini-kpi"><span>Ngân sách API đã dùng</span><strong>${esc(fmtUsd(bud.known || 0))} / ${esc(fmtUsd(bud.hard || 0))}</strong></div>
             <div class="mini-kpi"><span>Lượt phân tích đang xem</span><strong>${report ? `#${esc(report.run_id)} · ${esc(report.total_tokens || 0)} token · ${esc(report.response_time || 0)}s` : "Chưa có"}</strong></div>
             <div class="mini-kpi"><span>Hồ sơ bằng chứng gốc</span><strong>${data.urls.proof ? `<a style="color:var(--sky)" href="${esc(data.urls.proof)}">Mở hồ sơ kiểm chứng →</a>` : "—"}</strong></div>
           </div>
           ${normOps.length ? `<div class="stale-chip" style="border-color:rgba(45,212,191,.35);background:rgba(45,212,191,.1);color:#99f6e4"><span>Báo cáo #${esc(report?.run_id)} đã qua chuẩn hóa trình bày an toàn (${normOps.length} mục: chỉ dọn định dạng/mã lặp; giữ nguyên 100% số liệu &amp; phản hồi gốc).</span></div>` : ""}
           ${latestFailed ? `<div class="stale-chip"><span>Lưu ý: Lượt gần nhất (#${esc(latestFailed.run_id)} lúc ${esc(shortDate(latestFailed.analyzed_at))}) ${latestFailed.display_mode === "partial" ? "chỉ đạt hiển thị một phần (Cần đối chiếu)" : "không đạt kiểm chứng toàn phần"} nên không thay thế báo cáo hợp lệ gần nhất.</span>${page.viewing_old_run && data.urls.latest ? `<a href="${esc(data.urls.latest)}">← Về báo cáo mới nhất</a>` : ""}</div>` : ""}
           ${validHistory.length ? `<h4 style="margin:6px 0 0;display:flex;justify-content:space-between;align-items:center"><span>Các báo cáo AI có thể mở lại (${validHistory.length})</span>${page.viewing_old_run && data.urls.latest ? `<a class="btn-link" href="${esc(data.urls.latest)}">← Về báo cáo mới nhất</a>` : ""}</h4><div class="tbl-wrap"><table class="tbl"><thead><tr><th>Thời điểm</th><th>Phạm vi / Tóm tắt</th><th>Mở lại</th></tr></thead><tbody>
           ${validHistory.map((r) => `<tr><td style="white-space:nowrap">${esc(shortDate(r.analyzed_at))}</td><td>${r.scope_label ? `<span class="pill pill-info" style="margin-right:6px">${esc(r.scope_label)}</span>` : ""}${r.display_mode === "partial" ? `<span class="pill pill-warn" style="margin-right:6px">Cần đối chiếu</span>` : ""}${esc(r.headline || (r.event_id ? "Sự cố #" + r.event_id : "Phân tích hệ thống"))}</td><td style="white-space:nowrap">${report && Number(r.run_id) === Number(report.run_id) ? `<span class="pill pill-ok">Đang xem</span>` : `<a href="${esc(buildUrl({ mode, run_id: r.run_id, event_id: r.event_id || "", host: mode === "system" ? (r.scope_host ?? "") : "", window: mode === "system" ? (r.scope_window || "1h") : "" }))}">Xem #${esc(r.run_id)}</a>`}</td></tr>`).join("")}
           </tbody></table></div>` : ""}
           ${trRows.length ? (() => {
             const ts = live?.trend_stats || {};
             return `<h4 style="margin:6px 0 0">Đối chứng sai số dự báo (MAE · lịch sử 1 giờ gần nhất)</h4>
             <p style="margin:2px 0 6px;font-size:12.5px;color:var(--dim)">Đủ điều kiện: <b>${esc(ts.ready_pairs ?? 0)}/${esc(ts.total_pairs ?? trRows.length)}</b> chuỗi · Tốt hơn giữ nguyên: <b>${esc(ts.better_than_hold ?? 0)}</b> · Kém hơn: <b>${esc(ts.worse_than_hold ?? 0)}</b> · Bằng nhau: <b>${esc(ts.equal_to_hold ?? 0)}</b> (${esc(ts.matched_pairs_total ?? 0)} cặp mẫu đối chiếu 1 giờ).</p>
             <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Thiết bị</th><th>Chỉ số</th><th>Hiện tại</th><th>Dự báo</th><th>MAE dự báo</th><th>MAE giữ nguyên</th></tr></thead><tbody>
             ${trRows.map((t) => `<tr><td>${esc(t.host)}</td><td>${esc(metricLabel(t.metric, t.metric_key))}</td><td>${esc(fmtNum(t.actual, t.units))}</td><td>${t.state === "ready" ? esc(fmtNum(t.forecast, t.units)) : "—"}</td><td>${esc(fmtNum(t.backtest?.forecast_error?.mae, maeUnit(t.units)))}</td><td>${esc(fmtNum(t.backtest?.persistence_error?.mae, maeUnit(t.units)))}</td></tr>`).join("")}
             </tbody></table></div>`;
           })() : ""}
           ${(aiData.limitations || []).length ? `<h4 style="margin:6px 0 0">Giới hạn dữ liệu</h4><ul style="margin:0;padding-left:18px;color:var(--dim)">${aiData.limitations.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}`
        );
      }
    });

    render();
    if (data.confirmation) {
      openConfirmModal();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
