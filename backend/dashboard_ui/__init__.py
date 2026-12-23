"""Loopback-only dashboard with opt-in guarded analysis dispatch."""
from pathlib import Path
from . import repository as repo
import sqlite3


def create_app(lab, *, preview_enabled=False, dispatch_enabled=False):
    from flask import Flask, render_template, request, abort, jsonify, session, redirect, url_for
    import secrets, hmac, threading, time
    from werkzeug.exceptions import SecurityError
    preview_enabled = bool(preview_enabled or dispatch_enabled)
    lab = Path(lab).resolve()
    app = Flask(__name__)
    app.config.update(TRUSTED_HOSTS=['127.0.0.1','localhost'], MAX_CONTENT_LENGTH=16384)
    app.config['PREVIEW_ENABLED'] = bool(preview_enabled)
    if preview_enabled:
        app.secret_key = secrets.token_bytes(32)
        app.config.update(SESSION_COOKIE_NAME='zbx_preview', SESSION_COOKIE_HTTPONLY=True,
                          SESSION_COOKIE_SAMESITE='Strict', SESSION_COOKIE_SECURE=False)
    app.jinja_env.globals.update(preview_enabled=bool(preview_enabled), dispatch_enabled=bool(dispatch_enabled))
    app.jinja_env.filters.update(num=repo.fmt_num, moment=repo.fmt_time, usd=repo.fmt_usd, pretty=repo.pretty)
    app.jinja_env.globals.update(modes=repo.MODES, validations=repo.VALIDATIONS,
                                 scopes=repo.SCOPES, types=repo.TYPES, evidence_label=repo.evidence_label)

    @app.before_request
    def local_only():
        # Flask records a routing SecurityError before running before_request.
        # Preserve that rejection even for non-GET or non-loopback requests.
        if isinstance(request.routing_exception, SecurityError):
            raise request.routing_exception
        if request.remote_addr != '127.0.0.1': abort(403)
        if request.method not in ('GET','HEAD','OPTIONS'):
            if not (request.method == 'POST' and ((preview_enabled and request.endpoint == 'preview_request') or (dispatch_enabled and request.endpoint == 'execute_request'))):
                abort(405)

    @app.after_request
    def headers(response):
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        # Same-origin HTML form POSTs must retain their Origin header.
        # Do not send a Referer to a different origin. Keep no-referrer
        # for all other dashboard routes.
        response.headers['Referrer-Policy'] = (
            'same-origin' if request.endpoint in ('analysis_form', 'preview_request', 'execute_request', 'operator_result')
            else 'no-referrer'
        )
        response.headers['Content-Security-Policy']=("default-src 'none'; style-src 'self'; img-src 'self'; "
             "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
        return response

    @app.errorhandler(SecurityError)
    def security_error(exc):
        # Invalid Host can leave Flask without a URL adapter. Do not render
        # templates, call url_for, or reflect the untrusted Host in the body.
        return app.response_class(
            '400 Bad Request: Invalid request.\n',
            status=400, mimetype='text/plain'
        )

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    def http_error(exc):
        return render_template('error.html', title='Không thể mở trang', message='Yêu cầu không hợp lệ hoặc không được phép.', code=exc.code),exc.code

    @app.errorhandler(sqlite3.Error)
    @app.errorhandler(ValueError)
    @app.errorhandler(KeyError)
    @app.errorhandler(OSError)
    def archive_error(exc):
        # Do not expose SQL, paths, credentials, or tracebacks to the browser.
        app.logger.warning('Dashboard archive/read error: %s',type(exc).__name__)
        return render_template('error.html', title='Không đọc được kho lưu trữ', message='Kiểm tra SQLite và cấu hình trên máy chủ.', code=503),503

    @app.get('/')
    def home():
        with repo.archive(lab) as con:
            data=repo.overview(con); cost=repo.budget(con,lab)
        return render_template('home.html', title='Tổng quan', data=data, cost=cost)

    @app.get('/history')
    def history():
        mode=request.args.get('mode',''); validation=request.args.get('validation',''); page=request.args.get('page','1')
        if not page.isascii() or not page.isdigit() or len(page)>7: abort(400)
        try:
            with repo.archive(lab) as con: data=repo.history(con,mode,validation,int(page))
        except ValueError: abort(400)
        return render_template('history.html',title='Lịch sử phân tích',data=data)

    @app.get('/runs/<int:run_id>')
    def detail(run_id):
        if not 1<=run_id<=2**63-1: abort(404)
        with repo.archive(lab) as con: data=repo.run_detail(con,run_id)
        if data is None: abort(404)
        return render_template('detail.html',title=modes_label(data['mode']),data=data)

    @app.get('/budget')
    def budget_page():
        with repo.archive(lab) as con:
            data=repo.overview(con); cost=repo.budget(con,lab); rows=repo.attempts(con)
        return render_template('budget.html',title='Ngân sách API',data=data,cost=cost,rows=rows)

    @app.get('/health')
    def health():
        with repo.archive(lab) as con: data=repo.overview(con)
        return jsonify(status='ok', database='readonly', api_attempts=data['attempts'],
                       analysis_results=data['counts'], known_tokens=data['known_tokens'])
    if preview_enabled:
        from . import preview
        lock = threading.Lock()
        last_finished = None
        if dispatch_enabled:
            from .dispatch import PendingPlans
            pending = PendingPlans()

        def render_analysis(csrf, selected='', event_id='', data=None, error=None, result=None):
            if not dispatch_enabled:
                return render_template('analysis.html', title='Chuẩn bị phân tích AI', csrf=csrf,
                                       selected=selected, event_id=event_id, data=data, error=error)
            with repo.archive(lab) as con:
                latest = repo.overview(con)['latest']
                cost = repo.budget(con, lab)
            return render_template('operator.html', title='Phân tích AI', csrf=csrf,
                                   selected=selected, event_id=event_id, data=data, error=error,
                                   result=result, latest=latest, cost=cost)

        @app.get('/analysis')
        def analysis_form():
            if 'preview_csrf' not in session:
                session['preview_csrf'] = secrets.token_urlsafe(32)
            return render_analysis(session['preview_csrf'])

        @app.post('/analysis/preview')
        def preview_request():
            nonlocal last_finished
            if request.headers.get('Sec-Fetch-Site') == 'cross-site':
                abort(403)
            origin = request.headers.get('Origin')
            if origin is not None and origin != request.host_url.rstrip('/'):
                abort(403)
            if request.mimetype != 'application/x-www-form-urlencoded':
                abort(400)
            if set(request.form) != {'csrf', 'mode', 'event_id'} or any(len(request.form.getlist(key)) != 1 for key in request.form):
                abort(400)
            supplied = request.form['csrf']
            expected = session.get('preview_csrf')
            if not isinstance(expected, str) or not supplied.isascii() or len(supplied) > 128 or not hmac.compare_digest(supplied, expected):
                abort(403)
            mode, event_id = request.form['mode'], request.form['event_id']
            try:
                preview.validate_selection(mode, event_id)
            except ValueError:
                abort(400)
            if not lock.acquire(blocking=False):
                return render_analysis(expected, mode, event_id, error='Đang xử lý yêu cầu khác.'), 409
            try:
                if last_finished is not None and time.monotonic() - last_finished < 5:
                    return render_analysis(expected, mode, event_id, error='Vui lòng đợi ít nhất 5 giây giữa hai lần chuẩn bị.'), 429
                # Preparation never calls Policy.execute or Gateway.
                try:
                    if dispatch_enabled:
                        pending.discard(expected)
                        data, plan = preview.prepare_with_plan(lab, mode, event_id)
                        if data['policy_enabled'] and data['simulation'] == 'admitted':
                            data['confirmation'] = pending.put(expected, plan)
                    else:
                        data = preview.prepare(lab, mode, event_id)
                except Exception as exc:
                    app.logger.warning('Analysis preview failed: %s', type(exc).__name__)
                    return render_analysis(expected, mode, event_id, error='Không chuẩn bị được dữ liệu hoặc kiểm tra ngân sách. Kiểm tra Zabbix và nhật ký máy chủ.'), 503
                finally:
                    last_finished = time.monotonic()
            finally:
                lock.release()
            return render_analysis(expected, mode, event_id, data=data)

        if dispatch_enabled:
            @app.get('/analysis/result/<int:run_id>')
            def operator_result(run_id):
                if not 1 <= run_id <= 2**63-1: abort(404)
                with repo.archive(lab) as con:
                    result = repo.run_detail(con, run_id)
                if result is None: abort(404)
                if 'preview_csrf' not in session:
                    session['preview_csrf'] = secrets.token_urlsafe(32)
                return render_analysis(session['preview_csrf'], result['mode'], result['event_id'] or '', result=result)

            @app.post('/analysis/execute')
            def execute_request():
                # A paid action requires an exact same-origin form and a session-bound
                # single-use confirmation. The plan never comes from browser input.
                import analysis_policy as policy
                if request.headers.get('Origin') != request.host_url.rstrip('/') or request.headers.get('Sec-Fetch-Site') == 'cross-site':
                    abort(403)
                if request.mimetype != 'application/x-www-form-urlencoded': abort(400)
                if set(request.form) != {'csrf','confirmation','approve'} or any(len(request.form.getlist(k)) != 1 for k in request.form): abort(400)
                expected = session.get('preview_csrf'); supplied = request.form['csrf']
                if not isinstance(expected,str) or not supplied.isascii() or len(supplied)>128 or not hmac.compare_digest(supplied,expected): abort(403)
                if request.form['approve'] != 'yes': abort(400)
                if not lock.acquire(blocking=False):
                    return render_analysis(expected,error='Đang xử lý yêu cầu khác. Chưa gửi yêu cầu này.'),409
                try:
                    plan = pending.take(expected,request.form['confirmation'])
                    if plan is None:
                        return render_analysis(expected,error='Yêu cầu đã hết hạn hoặc đã được sử dụng. Hãy chuẩn bị dữ liệu mới.'),409
                    try:
                        result = policy.execute(plan,lab,allow_paid=True)
                    except Exception as exc:
                        app.logger.warning('Analysis execution failed: %s',type(exc).__name__)
                        return render_analysis(expected,error='Không xác nhận được kết quả gửi. Kiểm tra lịch sử và nhật ký trước khi thử yêu cầu mới.'),503
                    state = result['state']
                    if state in ('completed','reused','failed_validation'):
                        with repo.archive(lab) as con:
                            row = con.execute('SELECT run_id FROM analysis_runs WHERE source_name=?',(result['source_name'],)).fetchone()
                        if row is None:
                            return render_analysis(expected,error='Chưa tìm thấy kết quả trong kho lưu trữ. Không tự gọi lại.'),503
                        return redirect(url_for('operator_result',run_id=row[0]),code=303)
                    labels = {'paid_disabled':'Chính sách chưa cho phép gọi AI.','budget_blocked':'Vượt hạn mức chi phí.','cooldown':'Chưa hết thời gian nghỉ giữa hai lần phân tích.','duplicate_blocked':'Yêu cầu trùng đã bị chặn.','pricing_review_required':'Cần kiểm tra lại biểu giá.','reconciliation_required':'Cần đối soát dữ liệu sử dụng API.','policy_limit':'Yêu cầu vượt giới hạn chính sách.','busy':'Đang có yêu cầu khác.','pre_dispatch_invalid':'Dữ liệu không còn hợp lệ.','api_error':'API trả lỗi. Lượt gọi đã được ghi nhận; không tự thử lại.','needs_review':'Cần kiểm tra nhật ký và kho lưu trữ; không tự thử lại.'}
                    return render_analysis(expected,error=labels.get(state,'Yêu cầu không hoàn thành. Kiểm tra nhật ký.')),409
                finally:
                    lock.release()
    return app


def modes_label(mode): return 'Chi tiết phân tích '+repo.MODES[mode].lower()
