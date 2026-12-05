import io
import os
import re
import base64
import logging
import requests
from PIL import Image, ImageOps
from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone
import datetime
from .models import RestroomReport, SuspiciousActivityLog, AuditLog, UserProfile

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
