import io
import os
import re
import hmac
import base64
import hashlib
import logging
import unicodedata
from urllib.parse import urlparse, parse_qs
import requests
from PIL import Image, ImageOps
from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone
import datetime
from .models import RestroomReport, RestroomLocation, SuspiciousActivityLog, AuditLog, UserProfile


# ---------------------------------------------------------------------------
# Shared Restroom Registry + tamper-evident QR URLs & legacy UARC payloads
# Primary QR URL:  <scheme>://<host>/report/?station=<loc_id>-<hmac10>
# Legacy payload:  UARC|LOC:<location id>|NAME:<ascii restroom name>|CAT:<category or empty>|SIG:<hmac>
# ---------------------------------------------------------------------------
QR_PREFIX = 'UARC'
QR_ARCHIVED_SUFFIX = ' [Archived]'
QR_VALID_CATEGORIES = ('Plumbing', 'Cleanliness', 'Supplies', 'Damaged Fixtures', 'Other')
QR_INVALID_MESSAGE = "Invalid QR Code: Please scan or upload an official UA RESTROOMCARE poster."

# (building, floor, room_number, gender) - seeded into RestroomLocation when missing.
DEFAULT_CAMPUS_RESTROOMS = [
    ("Main Building", "1st Floor", "MB-1F-M", "Male"),
    ("Main Building", "1st Floor", "MB-1F-F", "Female"),
    ("Main Building", "2nd Floor", "MB-2F-M", "Male"),
    ("Main Building", "2nd Floor", "MB-2F-F", "Female"),
    ("St. Thomas Aquinas Building", "1st Floor", "STA-1F-M", "Male"),
    ("St. Thomas Aquinas Building", "1st Floor", "STA-1F-F", "Female"),
    ("St. Thomas Aquinas Building", "2nd Floor", "STA-2F-M", "Male"),
    ("St. Thomas Aquinas Building", "2nd Floor", "STA-2F-F", "Female"),
    ("College of Information Technology (CIT) Wing", "Restroom", "CIT-RR", "All-Gender"),
    ("University Library", "Ground Floor Restroom", "LIB-GF", "All-Gender"),
    ("University Gymnasium / Covered Court", "Restroom", "GYM-RR", "All-Gender"),
    ("Campus Canteen / Cafeteria", "Restroom", "CAF-RR", "All-Gender"),
    ("Admin & Faculty Lounge", "Restroom", "LNG-RR", "All-Gender"),
    ("Campus-Wide", "All-Gender / PWD Accessible Restroom", "PWD-RR", "All-Gender"),
]


def active_restrooms_qs():
    """Return active QR registry stations, excluding archived stations while preserving historical reports."""
    return RestroomLocation.objects.exclude(room_number__endswith=QR_ARCHIVED_SUFFIX)


def is_restroom_archived(loc):
    return bool(loc and (loc.room_number or '').endswith(QR_ARCHIVED_SUFFIX))


def archive_restroom_location(loc):
    """Remove a restroom from the active QR registry without deleting the row or cascading historical reports."""
    if not is_restroom_archived(loc):
        base = (loc.room_number or 'STATION')[:50 - len(QR_ARCHIVED_SUFFIX)]
        loc.room_number = f"{base}{QR_ARCHIVED_SUFFIX}"
        loc.save(update_fields=['room_number'])
    return loc


def ensure_default_restrooms():
    """Seed any missing default UA campus restrooms (never re-seeds admin-removed archived defaults)."""
    existing = set()
    for (b, f, r, g) in RestroomLocation.objects.values_list('building', 'floor', 'room_number', 'gender'):
        clean_r = r[:-len(QR_ARCHIVED_SUFFIX)] if r.endswith(QR_ARCHIVED_SUFFIX) else r
        existing.add((b, f, clean_r, g))
    missing = [
        RestroomLocation(building=b, floor=f, room_number=r, gender=g)
        for (b, f, r, g) in DEFAULT_CAMPUS_RESTROOMS
        if (b, f, r, g) not in existing
    ]
    if missing:
        RestroomLocation.objects.bulk_create(missing)
    return len(missing)


def restroom_display_name(loc):
    """Canonical restroom name shown on posters and in 'Verified Restroom Location: ...'."""
    return f"{loc.building} \u2013 {loc.floor} ({loc.gender})"


def restroom_verified_label(loc):
    """Locked badge label including exact station number."""
    return f"{restroom_display_name(loc)} \u2022 Station #{loc.pk}"


def _ascii_safe(text):
    folded = unicodedata.normalize('NFKD', str(text or '')).encode('ascii', 'ignore').decode('ascii')
    return re.sub(r'\s+', ' ', folded.replace('|', '/')).strip()


def _qr_signature(body):
    digest = hmac.new(settings.SECRET_KEY.encode('utf-8'), body.encode('utf-8'), hashlib.sha256).hexdigest()
    return digest[:12]


def _station_signature(loc_id):
    msg = f"UARC-STATION:{int(loc_id)}".encode('utf-8')
    return hmac.new(settings.SECRET_KEY.encode('utf-8'), msg, hashlib.sha256).hexdigest()[:10]


def build_station_code(loc):
    """Tamper-evident query token for /report/?station=<id>-<hmac10>."""
    return f"{loc.pk}-{_station_signature(loc.pk)}"


def build_qr_url(request, loc, path='/report/'):
    """Full protected report URL encoded into printable QR posters."""
    scheme = request.scheme if request else 'https'
    host = request.get_host() if request else 'ua-restroomcare.vercel.app'
    return f"{scheme}://{host}{path}?station={build_station_code(loc)}"


def resolve_station_code(code):
    """Validate a ?station=<id>-<hmac10> token against active registry stations. Returns RestroomLocation or None."""
    if not code or not isinstance(code, str):
        return None
    token = code.strip()
    if '-' not in token:
        return None
    id_part, sig_part = token.split('-', 1)
    if not id_part.isdigit() or not sig_part:
        return None
    loc_id = int(id_part)
    if not hmac.compare_digest(_station_signature(loc_id), sig_part):
        return None
    return active_restrooms_qs().filter(pk=loc_id).first()


def build_qr_payload(loc, category=''):
    category = category if category in QR_VALID_CATEGORIES else ''
    body = f"{QR_PREFIX}|LOC:{loc.pk}|NAME:{_ascii_safe(restroom_display_name(loc))}|CAT:{category}"
    return f"{body}|SIG:{_qr_signature(body)}"


def parse_qr_payload(raw):
    """Validate either a full /report/?station=<code> QR URL or a legacy UARC|... payload.
    Returns (RestroomLocation, category) for active stations only, or None."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()

    # 1. Protected report URL format: https://<host>/report/?station=<id>-<hmac>
    if text.startswith(('http://', 'https://', '/report', '/submit')):
        try:
            parsed = urlparse(text)
        except ValueError:
            return None
        clean_path = parsed.path.rstrip('/')
        if clean_path in ('/report', '/submit'):
            qs = parse_qs(parsed.query)
            station_vals = qs.get('station') or []
            if len(station_vals) == 1:
                loc = resolve_station_code(station_vals[0])
                if loc is None:
                    return None
                cat_vals = qs.get('cat') or qs.get('category') or []
                category = cat_vals[0].strip() if cat_vals else ''
                if category and category not in QR_VALID_CATEGORIES:
                    return None
                return loc, category
        return None

    # 2. Legacy UARC|LOC:<id>|NAME:<name>|CAT:<cat>|SIG:<hmac> format
    parts = text.split('|')
    if len(parts) != 5 or parts[0] != QR_PREFIX:
        return None
    loc_part, name_part, cat_part, sig_part = parts[1:]
    if not (loc_part.startswith('LOC:') and name_part.startswith('NAME:')
            and cat_part.startswith('CAT:') and sig_part.startswith('SIG:')):
        return None
    body = '|'.join(parts[:4])
    if not hmac.compare_digest(_qr_signature(body), sig_part[4:]):
        return None
    try:
        loc_id = int(loc_part[4:])
    except ValueError:
        return None
    category = cat_part[4:]
    if category and category not in QR_VALID_CATEGORIES:
        return None
    loc = active_restrooms_qs().filter(pk=loc_id).first()
    if loc is None:
        return None
    return loc, category

logger = logging.getLogger(__name__)


def compress_image_to_base64(image_file, max_dimension=1200, quality=80):
    """
    Compresses an uploaded image file to max width/height (default 1200px)
    at JPEG quality (default 80), and returns a data URI string: 'data:image/jpeg;base64,...'
    Safe against corrupt files, resets file seek pointer.
    """
    if not image_file:
        return ""
    try:
        if hasattr(image_file, 'seek'):
            image_file.seek(0)
        img = Image.open(image_file)
        try:
            img = ImageOps.exif_transpose(img)
        except Exception:
            pass

        if img.mode in ('RGBA', 'LA'):
            background = Image.new('RGB', img.size, (255, 255, 255))
            background.paste(img, mask=img.split()[-1])
            img = background
        elif img.mode != 'RGB':
            img = img.convert('RGB')

        if img.width > max_dimension or img.height > max_dimension:
            resample_filter = getattr(getattr(Image, 'Resampling', Image), 'LANCZOS', Image.LANCZOS)
            img.thumbnail((max_dimension, max_dimension), resample=resample_filter)

        buffer = io.BytesIO()
        img.save(buffer, format='JPEG', quality=quality, optimize=True)
        encoded = base64.b64encode(buffer.getvalue()).decode('utf-8')

        if hasattr(image_file, 'seek'):
            image_file.seek(0)

        return f"data:image/jpeg;base64,{encoded}"
    except Exception:
        if hasattr(image_file, 'seek'):
            try:
                image_file.seek(0)
            except Exception:
                pass
        return ""


def get_client_ip(request):
    if not request:
        return None
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def check_rate_limit_and_duplicates(user, location, category, is_urgent=False, request=None):
    now = timezone.now()
    one_hour_ago = now - datetime.timedelta(hours=1)
    ip = get_client_ip(request)

    # 1. Hourly Rate Limit Check (Max 3 reports per hour)
    recent_reports_count = RestroomReport.objects.filter(
        user=user,
        created_at__gte=one_hour_ago
    ).count()

    MAX_HOURLY_LIMIT = 3
    if recent_reports_count >= MAX_HOURLY_LIMIT:
        reason_text = (
            f"Hourly submission limit exceeded: {recent_reports_count + 1} submissions attempted within 1 hour."
        )
        SuspiciousActivityLog.objects.create(
            user=user,
            reason=reason_text,
            ip_address=ip
        )
        log_audit_event(
            user,
            "Rate Limit Violation",
            f"Blocked from submitting report at {location}. Reached {recent_reports_count} submissions/hr limit.",
            request
        )
        return False, (
            f"Rate Limit Exceeded: You have reached the hourly submission limit of {MAX_HOURLY_LIMIT} reports per hour. "
            "Please wait before submitting another report."
        ), None

    # 2. Duplicate Active Report Check for same location and category
    active_statuses = ['Pending', 'Under Review', 'Verified', 'In Progress']
    existing_duplicate = RestroomReport.objects.filter(
        location=location,
        category=category,
        status__in=active_statuses
    ).order_by('-created_at').first()

    if existing_duplicate:
        category_name = existing_duplicate.get_category_display() if hasattr(existing_duplicate, 'get_category_display') else category
        reason_text = (
            f"Duplicate report attempted for Location '{location}' and Category '{category}'. "
            f"Active Report #{existing_duplicate.id} is currently '{existing_duplicate.status}'."
        )
        SuspiciousActivityLog.objects.create(
            user=user,
            reason=reason_text,
            ip_address=ip
        )
        log_audit_event(
            user,
            "Duplicate Report Blocked",
            f"Attempted duplicate report for {location} ({category}). Active report #{existing_duplicate.id} exists with status '{existing_duplicate.status}'.",
            request
        )
        return False, (
            f"Duplicate Report Blocked: An active maintenance report (#{existing_duplicate.id}) already exists "
            f"for {location} under category '{category_name}'. Current status: '{existing_duplicate.status}'."
        ), existing_duplicate

    return True, None, None


def get_user_role(user):
    """Role label from UserProfile.role (admin for superusers/staff without a profile)."""
    if user is None or not getattr(user, 'pk', None):
        return 'unregistered'
    profile = getattr(user, 'profile', None)
    if profile is not None and profile.role:
        return profile.role
    if user.is_superuser or user.is_staff:
        return 'admin'
    return 'unknown'


def log_audit_event(actor, action, details="", request=None, username=None, role=None):
    """Record an audit entry. Timestamp is automatic; username and role are stored in the
    details prefix so they survive even when there is no authenticated actor (failed logins)."""
    ip = get_client_ip(request)
    # Ensure actor is a valid User instance or None
    user_actor = actor if getattr(actor, 'is_authenticated', False) else None
    if username is None:
        username = user_actor.get_username() if user_actor else 'anonymous'
    if role is None:
        role = get_user_role(user_actor) if user_actor else 'anonymous'
    AuditLog.objects.create(
        actor=user_actor,
        action=action,
        details=f"[user={username}|role={role}] {details}".rstrip(),
        ip_address=ip
    )


def normalize_ph_phone(raw_phone):
    """Normalize a Philippine mobile number (09XXXXXXXXX or +639XXXXXXXXX) to +639XXXXXXXXX, or None."""
    if not raw_phone:
        return None
    cleaned = re.sub(r'[\s\-\(\)]+', '', str(raw_phone).strip())
    if re.fullmatch(r'\+639\d{9}', cleaned):
        return cleaned
    if re.fullmatch(r'639\d{9}', cleaned):
        return '+' + cleaned
    if re.fullmatch(r'09\d{9}', cleaned):
        return '+63' + cleaned[1:]
    if re.fullmatch(r'9\d{9}', cleaned):
        return '+63' + cleaned
    return None


def mask_phone_number(norm_phone):
    """Return a privacy-masked phone number such as '+63 9•• ••• 4567'."""
    if not norm_phone or len(norm_phone) < 4:
        return 'registered mobile'
    return f"+63 9•• ••• {norm_phone[-4:]}"


def find_profile_by_phone(raw_phone):
    """Safely look up a Student/Faculty UserProfile by registered Philippine mobile number."""
    norm = normalize_ph_phone(raw_phone)
    if not norm:
        return None
    local_fmt = '0' + norm[3:]  # 09XXXXXXXXX
    # Fast indexed lookup for normalized/local formats first
    profile = (
        UserProfile.objects.select_related('user')
        .exclude(role='admin')
        .filter(phone_number__in=[norm, local_fmt, norm[1:]])
        .first()
    )
    if profile:
        return profile
    # Fallback scan handles formatted or custom-decrypted phone fields safely
    for candidate in UserProfile.objects.select_related('user').exclude(role='admin').exclude(phone_number__isnull=True).exclude(phone_number=''):
        if normalize_ph_phone(candidate.phone_number) == norm:
            return candidate
    return None


def send_sms_otp(phone_number, otp_code):
    """Dispatch a 6-digit SMS OTP via configured Philippine SMS gateway (Semaphore/Twilio),
    falling back to safe server logging when env vars are not configured."""
    norm = normalize_ph_phone(phone_number) or str(phone_number)
    message_text = (
        f"UA RESTROOMCARE: Your password reset verification code is {otp_code}. "
        "Valid for 1 minute (60 seconds). Do not share this code."
    )

    sms_api_key = os.environ.get('SMS_API_KEY') or getattr(settings, 'SMS_API_KEY', '')
    sms_sender = os.environ.get('SMS_SENDER_NAME') or getattr(settings, 'SMS_SENDER_NAME', 'UARestroom')

    if sms_api_key:
        try:
            resp = requests.post(
                'https://api.semaphore.co/api/v4/messages',
                data={
                    'apikey': sms_api_key,
                    'number': norm,
                    'message': message_text,
                    'sendername': sms_sender,
                },
                timeout=6,
            )
            if resp.status_code in (200, 201):
                return {'sent': True, 'provider': 'semaphore'}
            logger.warning("Semaphore SMS gateway returned status %s for %s", resp.status_code, mask_phone_number(norm))
            return {'sent': False, 'provider': 'semaphore', 'status': resp.status_code}
        except Exception as exc:
            logger.warning("SMS gateway error (Semaphore): %s", exc)
            return {'sent': False, 'provider': 'semaphore', 'error': str(exc)}

    twilio_sid = os.environ.get('TWILIO_ACCOUNT_SID', '')
    twilio_token = os.environ.get('TWILIO_AUTH_TOKEN', '')
    twilio_from = os.environ.get('TWILIO_FROM_NUMBER', '')
    if twilio_sid and twilio_token and twilio_from:
        try:
            resp = requests.post(
                f"https://api.twilio.com/2010-04-01/Accounts/{twilio_sid}/Messages.json",
                data={'From': twilio_from, 'To': norm, 'Body': message_text},
                auth=(twilio_sid, twilio_token),
                timeout=6,
            )
            if resp.status_code in (200, 201):
                return {'sent': True, 'provider': 'twilio'}
            logger.warning("Twilio SMS gateway returned status %s", resp.status_code)
            return {'sent': False, 'provider': 'twilio', 'status': resp.status_code}
        except Exception as exc:
            logger.warning("SMS gateway error (Twilio): %s", exc)
            return {'sent': False, 'provider': 'twilio', 'error': str(exc)}

    # Safe fallback when SMS gateway credentials are not configured
    logger.info("[SMS OTP Fallback] To=%s | Code=%s (expires in 60s)", mask_phone_number(norm), otp_code)
    return {'sent': True, 'provider': 'fallback_log'}


def mask_email_address(email):
    """Privacy-masked email such as 'n***@ua.edu.ph'."""
    email = (email or '').strip()
    if '@' not in email:
        return 'your registered email'
    local, domain = email.split('@', 1)
    return f"{local[:1]}***@{domain}"


def send_email_otp(user, to_email, otp_code):
    """Send the 6-digit password-reset OTP to the user's registered @ua.edu.ph email via SMTP."""
    name = (user.get_full_name() or user.username) if user else 'Student/Faculty'
    body = (
        f"Hello {name},\n\n"
        f"Your UA RESTROOMCARE password reset verification code is: {otp_code}\n\n"
        "This code expires in 2 minutes (120 seconds).\n\n"
        "Security reminder: never share this code with anyone. UA RESTROOMCARE staff will never ask for it. "
        "If you did not request a password reset, you can safely ignore this email.\n\n"
        "- UA RESTROOMCARE Security"
    )
    return send_mail(
        subject="[UA RESTROOMCARE] Password Reset OTP Verification Code",
        message=body,
        from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', None),
        recipient_list=[to_email],
        fail_silently=True,
    )


def send_institutional_security_email(to_email, subject, body):
    """Send an institutional @ua.edu.ph security notification safely without crashing."""
    if not to_email:
        return False
    try:
        send_mail(
            subject=subject,
            message=body,
            from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'UA RestroomCare Security <no-reply@ua.edu.ph>'),
            recipient_list=[to_email],
            fail_silently=True,
        )
        return True
    except Exception as exc:
        logger.warning("Failed to dispatch security email to %s: %s", to_email, exc)
        return False
