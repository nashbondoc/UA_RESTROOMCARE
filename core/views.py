import re
import json
import time
import hmac
import base64
import hashlib
import secrets
import datetime
import logging
import requests
from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone
from django.shortcuts import render, redirect, get_object_or_404
from django.http import HttpResponseNotAllowed, HttpResponse, FileResponse, Http404, JsonResponse
from django.utils._os import safe_join
from django.core.exceptions import SuspiciousFileOperation
from django.utils.http import url_has_allowed_host_and_scheme
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.hashers import make_password
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib.auth.views import (
    PasswordResetView,
    PasswordResetDoneView,
    PasswordResetConfirmView,
    PasswordResetCompleteView
)
from django.urls import reverse, reverse_lazy
from django.contrib import messages
from django.db.models import Q, Count, Case, When, Value, BooleanField

from .models import (
    RestroomReport,
    RestroomLocation,
    AuditLog,
    SuspiciousActivityLog,
    UserProfile,
    StoredFile,
    DuplicateRegistrationRequest,
)
from .forms import (
    RestroomReportForm,
    StudentRegistrationForm,
    InstitutionalPasswordResetForm,
    EmailOTPRequestForm,
    PhoneOTPVerifyResetForm,
)
from .utils import (
    check_rate_limit_and_duplicates,
    log_audit_event,
    get_client_ip,
    get_user_role,
    compress_image_to_base64,
    mask_email_address,
    send_email_otp,
    send_institutional_security_email,
    ensure_default_restrooms,
    active_restrooms_qs,
    archive_restroom_location,
    is_restroom_archived,
    restroom_display_name,
    restroom_verified_label,
    build_qr_url,
    build_qr_payload,
    resolve_station_code,
    parse_qr_payload,
    QR_ARCHIVED_SUFFIX,
    QR_INVALID_MESSAGE,
)


logger = logging.getLogger(__name__)


def is_admin(user):
    """Check if the user has administrative privileges."""
    if not user or not user.is_authenticated:
        return False
    if user.is_superuser or user.is_staff:
        return True
    profile = getattr(user, 'profile', None)
    return bool(profile and profile.role == 'admin')


def _serve_data_uri_or_stored_file(data_uri, file_field):
    """Stream raw image bytes from a stored data URI or StoredFile with private browser caching."""
    if data_uri and data_uri.startswith('data:') and ';base64,' in data_uri:
        header, b64_payload = data_uri.split(';base64,', 1)
        mime_type = header[5:] or 'image/jpeg'
        try:
            raw_bytes = base64.b64decode(b64_payload)
        except Exception:
            raise Http404
        resp = HttpResponse(raw_bytes, content_type=mime_type)
        resp['Cache-Control'] = 'private, max-age=86400'
        return resp

    if file_field and getattr(file_field, 'name', ''):
        stored = StoredFile.objects.filter(name=file_field.name.strip('/')).first()
        if stored is not None:
            resp = HttpResponse(bytes(stored.content), content_type=stored.content_type)
            resp['Cache-Control'] = 'private, max-age=86400'
            return resp
    raise Http404


def protected_media(request, path):
    """Serve uploaded files stored in the database (StoredFile model).

    ID card photos and incident report photos are persisted in PostgreSQL via
    core.storage.DatabaseStorage so they survive Vercel cold-starts and ephemeral
    filesystem resets. This view retrieves a row by its path name and streams the
    binary content back with the correct MIME type.
    """
    clean_path = path.strip('/')
    try:
        stored = StoredFile.objects.get(name=clean_path)
    except StoredFile.DoesNotExist:
        raise Http404
    resp = HttpResponse(bytes(stored.content), content_type=stored.content_type)
    resp['Cache-Control'] = 'private, max-age=86400'
    return resp


@login_required
def report_photo_view(request, report_id):
    """On-demand photo endpoint for incident report modals (owner or admin only)."""
    report = get_object_or_404(
        RestroomReport.objects.only('id', 'user_id', 'photo_data', 'photo'),
        id=report_id,
    )
    if not (is_admin(request.user) or report.user_id == request.user.id):
        raise Http404
    return _serve_data_uri_or_stored_file(report.photo_data, report.photo)


@login_required
def profile_id_photo_view(request, profile_id, side):
    """On-demand front/back ID photo endpoint for verifications (owner or admin only)."""
    if side not in ('front', 'back'):
        raise Http404
    fields = ('id', 'user_id', 'id_picture_data', 'id_picture') if side == 'front' else (
        'id', 'user_id', 'id_picture_back_data', 'id_picture_back'
    )
    profile = get_object_or_404(UserProfile.objects.only(*fields), id=profile_id)
    if not (is_admin(request.user) or profile.user_id == request.user.id):
        raise Http404
    if side == 'front':
        return _serve_data_uri_or_stored_file(profile.id_picture_data, profile.id_picture)
    return _serve_data_uri_or_stored_file(profile.id_picture_back_data, profile.id_picture_back)


@login_required
def duplicate_id_photo_view(request, req_id, side):
    """On-demand front/back ID photo endpoint for flagged duplicate registration attempts (admin only)."""
    if not is_admin(request.user) or side not in ('front', 'back'):
        raise Http404
    field = 'id_picture_data' if side == 'front' else 'id_picture_back_data'
    dup = get_object_or_404(DuplicateRegistrationRequest.objects.only('id', field), id=req_id)
    return _serve_data_uri_or_stored_file(getattr(dup, field), None)


def parse_ocr_text(image_file):
    """Safely parse text from an uploaded image file using Cloud OCR."""
    if not image_file:
        return ""
    try:
        image_file.seek(0)
        payload = {
            'apikey': 'helloworld',  # Standard API key for OCR.space
            'language': 'eng',
            'isOverlayRequired': False,
            'scale': True,
            'detectOrientation': True
        }
        files = {'file': (image_file.name, image_file.read(), image_file.content_type)}
        response = requests.post(
            'https://api.ocr.space/parse/image',
            files=files,
            data=payload,
            timeout=4
        )
        result = response.json()
        image_file.seek(0)

        if result.get('ParsedResults'):
            return result['ParsedResults'][0].get('ParsedText', '').lower()
    except Exception:
        pass
    finally:
        image_file.seek(0)
    return ""


# -------------------------------------------------------------
# 1. AUTHENTICATION & PORTAL ACCESS
# -------------------------------------------------------------

PENDING_MSG = (
    "Your account registration is currently pending administrative verification. "
    "You will be granted access once your student ID has been confirmed."
)


def _resolve_portal_user(identifier):
    """Find the REGISTERED account for an @ua.edu.ph email or numeric Student ID.
    Never creates accounts; returns None when nothing is registered."""
    is_ua_email = bool(re.match(r'^[a-zA-Z0-9._%+\-]+@ua\.edu\.ph$', identifier, re.IGNORECASE))
    if is_ua_email:
        return User.objects.filter(email__iexact=identifier).first()
    clean_target = re.sub(r'[^0-9]', '', identifier)
    if not clean_target:
        return None
    for profile in UserProfile.objects.select_related('user').exclude(student_id__isnull=True):
        if profile.student_id and re.sub(r'[^0-9]', '', profile.student_id) == clean_target:
            return profile.user
    return None


def _is_verified_for_portal(user):
    """Admins skip ID verification; student/professor need profile.is_verified == True."""
    if is_admin(user):
        return True
    profile = getattr(user, 'profile', None)
    return bool(profile and profile.is_verified)


def _log_failed_login(request, identifier, reason, user=None):
    log_audit_event(
        None,
        "Failed Login Attempt",
        f"Identifier '{identifier}' rejected: {reason}.",
        request,
        username=identifier or 'anonymous',
        role=get_user_role(user) if user else 'unregistered',
    )


def _safe_next_url(request):
    """Extract and validate a same-origin ?next= redirect target from POST or GET."""
    candidate = (request.POST.get('next') or request.GET.get('next') or '').strip()
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return ''


def login_view(request):
    """
    Main Student / Faculty Login Portal.
    - Credentials are checked only with django.contrib.auth.authenticate() against registered accounts.
    - Unregistered identifiers and wrong passwords are rejected immediately (no fallback / auto-create).
    - Non-admin roles must be is_active AND profile.is_verified before login() is called.
    - Admin accounts are bounced to the Admin Portal.
    - Preserves validated ?next= redirects (e.g. external QR camera scan -> /report/?station=...).
    """
    next_url = _safe_next_url(request)

    if request.user.is_authenticated:
        if is_admin(request.user):
            return redirect('admin_dashboard')
        if next_url:
            return redirect(next_url)
        return redirect('dashboard')

    if request.method != 'POST':
        return render(request, 'core/login.html', {'form': AuthenticationForm(), 'next': next_url})

    form = AuthenticationForm(request, data=request.POST)
    identifier = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')
    ctx = {'form': form, 'entered_username': identifier, 'next': next_url}

    # Admin usernames are not valid student identifiers: detect correct admin credentials first.
    admin_candidate = User.objects.filter(
        Q(username__iexact=identifier) | Q(email__iexact=identifier)
    ).first()
    if admin_candidate and is_admin(admin_candidate):
        if authenticate(request, username=admin_candidate.get_username(), password=password) is not None:
            log_audit_event(
                admin_candidate,
                "Blocked Admin Login (Student Portal)",
                "Admin account attempted to authenticate via Student Portal and was redirected to Admin Portal.",
                request
            )
            messages.error(
                request,
                "Access Denied: Administrative accounts must log in through the official Admin Portal."
            )
            return redirect('admin_login')

    # Strict identifier format: only a valid @ua.edu.ph email or numeric Student ID
    is_ua_email = bool(re.match(r'^[a-zA-Z0-9._%+\-]+@ua\.edu\.ph$', identifier, re.IGNORECASE))
    is_numeric_id = bool(re.match(r'^[0-9][0-9\-]*$', identifier)) and any(c.isdigit() for c in identifier)
    if not (is_ua_email or is_numeric_id):
        messages.error(
            request,
            "Invalid login format: Please enter a valid @ua.edu.ph institutional email or your numeric Student ID."
        )
        _log_failed_login(request, identifier, "invalid identifier format")
        return render(request, 'core/login.html', ctx)

    resolved_user = _resolve_portal_user(identifier)
    if resolved_user is None:
        messages.error(request, "Invalid @ua.edu.ph email, Student ID, or password. Please verify your credentials.")
        _log_failed_login(request, identifier, "no registered account")
        return render(request, 'core/login.html', ctx)

    user = authenticate(request, username=resolved_user.get_username(), password=password)
    if user is None:
        if not resolved_user.is_active and resolved_user.check_password(password):
            # Correct password, but the account is still awaiting admin verification.
            messages.warning(request, PENDING_MSG)
            _log_failed_login(request, identifier, "account pending verification (inactive)", resolved_user)
        else:
            messages.error(request, "Invalid @ua.edu.ph email, Student ID, or password. Please verify your credentials.")
            _log_failed_login(request, identifier, "wrong password", resolved_user)
        return render(request, 'core/login.html', ctx)

    if not user.is_active or not _is_verified_for_portal(user):
        messages.warning(request, PENDING_MSG)
        _log_failed_login(request, identifier, "account not verified", user)
        return render(request, 'core/login.html', ctx)

    login(request, user)
    log_audit_event(user, "Successful Sign-In", "Authenticated via Main Portal.", request)
    messages.success(request, f"Welcome back, {user.get_full_name() or user.username}!")
    if next_url:
        return redirect(next_url)
    return redirect('dashboard')


def admin_login_view(request):
    """
    Dedicated Admin Portal (/admin-portal/login/).
    - Uses authenticate(); only active admin accounts are signed in.
    - Student/Faculty credentials are blocked and flagged.
    """
    if request.user.is_authenticated:
        if is_admin(request.user):
            return redirect('admin_dashboard')
        messages.error(request, "Access Denied: This portal is strictly restricted to administrative personnel.")
        return redirect('dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        candidate = User.objects.filter(username__iexact=username).first()
        user = authenticate(request, username=candidate.get_username(), password=password) if candidate else None

        if user is not None:
            if not is_admin(user):
                log_audit_event(
                    user,
                    "Unauthorized Admin Portal Login Attempt",
                    f"Student/Faculty account '{username}' attempted to authenticate through Dedicated Admin Portal.",
                    request
                )
                SuspiciousActivityLog.objects.create(
                    user=user,
                    reason=f"Blocked student attempt to login via Dedicated Admin Portal.",
                    ip_address=get_client_ip(request)
                )
                messages.error(
                    request,
                    "Access Denied: This portal is strictly restricted to authorized administrative personnel."
                )
                return render(request, 'core/admin_login.html', {'entered_username': username})

            login(request, user)
            log_audit_event(
                user,
                "Successful Sign-In",
                "Administrator successfully authenticated through Dedicated Admin Portal.",
                request
            )
            messages.success(request, f"Welcome to the Admin Control Center, {user.get_full_name() or user.username}!")
            return redirect('admin_dashboard')

        if candidate and is_admin(candidate) and not candidate.is_active and candidate.check_password(password):
            messages.error(request, "Your administrative account is currently deactivated. Please contact campus IT.")
            _log_failed_login(request, username, "administrative account deactivated", candidate)
            return render(request, 'core/admin_login.html', {'entered_username': username})

        messages.error(request, "Invalid administrator credentials.")
        _log_failed_login(request, username, "invalid administrator credentials (Admin Portal)", candidate)
        return render(request, 'core/admin_login.html', {'entered_username': username})

    return render(request, 'core/admin_login.html')


@login_required
def logout_view(request):
    """Sign out: capture request.user (and role) BEFORE logout() clears the session, then audit it."""
    user = request.user
    username = user.get_username()
    role = get_user_role(user)
    logout(request)
    log_audit_event(user, "Sign-Out", f"User {username} signed out safely.", request, username=username, role=role)
    messages.info(request, "You have been logged out safely.")
    return redirect('login')


# -------------------------------------------------------------
# 2. STUDENT REGISTRATION & CLOUD OCR VERIFICATION
# -------------------------------------------------------------

def register_view(request):
    """
    Student Registration workflow:
    - Captures Student ID, Full Name, Institutional Email (@ua.edu.ph), Password,
      FRONT of ID (Photo/Name) and BACK of ID (Student ID number/Barcode).
    - Strict Duplication Check: Once an ID identity has been registered, it cannot be reused.
    - Cloud OCR Verification:
      - Back of ID is parsed for the critical Student ID number.
      - Front of ID is parsed for the Student Name.
      - Auto-activates if confirmed, else queues for manual review without exposing raw mechanics.
    """
    if request.user.is_authenticated:
        return redirect('dashboard')

    is_google_verified = request.GET.get('verified') == 'google' or request.session.get('google_verified_email') is not None
    verified_email = request.session.get('google_verified_email') or request.GET.get('email', '').strip()
    target_email = verified_email

    if request.method == 'POST':
        target_email = verified_email or request.POST.get('email', '').strip()
        form = StudentRegistrationForm(request.POST, request.FILES, lock_email=is_google_verified)
        if form.is_valid():
            # If came from verified google oauth, clean session
            request.session.pop('google_verified_email', None)
            uploaded_front = request.FILES.get('id_picture')
            uploaded_back = request.FILES.get('id_picture_back')
            input_student_id = form.cleaned_data['student_id'].strip()
            input_first_name = form.cleaned_data['first_name'].strip()
            input_last_name = form.cleaned_data['last_name'].strip()
            input_email = form.cleaned_data['email'].strip().lower()
            chosen_role = form.cleaned_data['role']
            if chosen_role not in ('student', 'professor'):
                chosen_role = 'student'

            # Duplicate Institutional Account / Re-Registration Security Guard
            clean_target = re.sub(r'[^a-zA-Z0-9]', '', input_student_id).lower()
            existing_user_by_email = (
                User.objects.filter(Q(email__iexact=input_email) | Q(username__iexact=input_email))
                .select_related('profile')
                .first()
            )
            existing_profile_by_id = None
            for cand in UserProfile.objects.select_related('user').exclude(student_id__isnull=True).exclude(student_id=''):
                if re.sub(r'[^a-zA-Z0-9]', '', cand.student_id).lower() == clean_target:
                    existing_profile_by_id = cand
                    break

            if existing_user_by_email or existing_profile_by_id:
                existing_user = existing_user_by_email or existing_profile_by_id.user
                if existing_user_by_email and existing_profile_by_id:
                    match_reason = 'both'
                elif existing_user_by_email:
                    match_reason = 'email'
                else:
                    match_reason = 'student_id'

                if is_admin(existing_user):
                    SuspiciousActivityLog.objects.create(
                        user=existing_user,
                        reason=f"Blocked duplicate registration attempt targeting administrative account '{existing_user.email}'.",
                        ip_address=get_client_ip(request),
                    )
                    log_audit_event(
                        None,
                        "Duplicate Registration Blocked",
                        f"Blocked attempt to re-register administrative account ({input_email} / ID: {input_student_id}).",
                        request,
                        username=input_email,
                        role=chosen_role,
                    )
                    messages.error(
                        request,
                        "Duplication Security Alert: This account is protected and cannot be re-registered."
                    )
                    return render(request, 'core/register.html', {'form': form})

                front_b64 = compress_image_to_base64(uploaded_front) if uploaded_front else ""
                back_b64 = compress_image_to_base64(uploaded_back) if uploaded_back else ""

                dup_req = DuplicateRegistrationRequest.objects.create(
                    existing_user=existing_user,
                    match_reason=match_reason,
                    submitted_role=chosen_role,
                    submitted_first_name=input_first_name,
                    submitted_last_name=input_last_name,
                    submitted_email=input_email,
                    submitted_student_id=input_student_id,
                    submitted_password_hash=make_password(form.cleaned_data['password']),
                    id_picture_data=front_b64,
                    id_picture_back_data=back_b64,
                    ip_address=get_client_ip(request),
                    status='pending',
                )

                log_audit_event(
                    None,
                    "Duplicate Registration Flagged",
                    f"Duplicate account submission #{dup_req.id} routed to Admin Verifications "
                    f"(Match: {match_reason} | Existing: {existing_user.email} | Submitted ID: {input_student_id}).",
                    request,
                    username=input_email,
                    role=chosen_role,
                )

                client_ip = get_client_ip(request)
                repeat_count = DuplicateRegistrationRequest.objects.filter(
                    Q(existing_user=existing_user) | (Q(ip_address=client_ip) if client_ip else Q(pk=dup_req.pk))
                ).count()
                if repeat_count >= 2:
                    SuspiciousActivityLog.objects.create(
                        user=existing_user,
                        reason=f"Repeated duplicate account registration attempts ({repeat_count}) targeting '{existing_user.email}' (ID: {input_student_id}).",
                        ip_address=client_ip,
                    )

                messages.warning(
                    request,
                    "Institutional Identity Protection: An account with this institutional email or ID already exists. "
                    "Your submission and dual-sided ID photos have been flagged for manual administrative review; "
                    "the existing account remains protected."
                )
                return redirect('login')

            is_auto_verified = False
            is_active_status = False

            # Clean strings for matching
            last_name_clean = input_last_name.lower()
            first_name_clean = input_first_name.lower()

            # 1. Parse Back of ID (where Student ID number is located)
            back_text = parse_ocr_text(uploaded_back)
            back_cleaned = re.sub(r'[^a-zA-Z0-9]', '', back_text)

            # 2. Parse Front of ID (where Name and Photo are located)
            front_text = parse_ocr_text(uploaded_front)
            front_cleaned = re.sub(r'[^a-zA-Z0-9]', '', front_text)

            combined_text = f"{back_text} {front_text}"
            combined_cleaned = f"{back_cleaned} {front_cleaned}"

            # Check for Student ID (primarily on back card)
            id_matched = (clean_target in back_cleaned) or (input_student_id.lower() in back_text) or (clean_target in combined_cleaned)
            # Check for Student Name (primarily on front card)
            name_matched = (last_name_clean in front_text) or (first_name_clean in front_text) or (last_name_clean in combined_text)

            if id_matched and name_matched:
                is_auto_verified = True
                is_active_status = True
                ocr_detail = f"ID '{input_student_id}' & Name '{input_last_name}' confirmed from front/back card."
                user_msg = "Identity Verified! Your ID details have been verified. You may now log in."
            elif id_matched or name_matched:
                ocr_detail = f"Partial card match (ID={id_matched}, Name={name_matched}). Sent to admin approval."
                user_msg = "Registration Received: Your identity verification is pending administrative review."
            else:
                ocr_detail = "OCR scans unclear. Sent to manual admin review."
                user_msg = "Registration Received: Your verification request has been queued for review."

            # Convert uploaded ID pictures to base64 data URIs for persistent DB storage
            front_b64 = compress_image_to_base64(uploaded_front) if uploaded_front else ""
            back_b64 = compress_image_to_base64(uploaded_back) if uploaded_back else ""

            # Reset file pointers before model saving
            if uploaded_front:
                uploaded_front.seek(0)
            if uploaded_back:
                uploaded_back.seek(0)

            # Create User record
            user = form.save(commit=False)
            user.username = input_email  # institutional email is the account username
            user.set_password(form.cleaned_data['password'])
            user.is_active = is_active_status
            user.save()

            # Create UserProfile record with Front and Back ID photos
            try:
                UserProfile.objects.create(
                    user=user,
                    role=chosen_role,
                    student_id=input_student_id,
                    id_picture=uploaded_front,
                    id_picture_back=uploaded_back,
                    id_picture_data=front_b64,
                    id_picture_back_data=back_b64,
                    is_verified=is_auto_verified
                )
            except OSError:
                # Fallback if filesystem storage is read-only
                UserProfile.objects.create(
                    user=user,
                    role=chosen_role,
                    student_id=input_student_id,
                    id_picture_data=front_b64,
                    id_picture_back_data=back_b64,
                    is_verified=is_auto_verified
                )

            # Log audit event
            log_audit_event(
                user,
                "Faculty Registration Submitted" if chosen_role == 'professor' else "Student Registration Submitted",
                f"Role: {chosen_role} | ID: {input_student_id} | Verified: {is_auto_verified} | Card Scans: {ocr_detail}",
                request
            )

            if is_auto_verified:
                messages.success(request, user_msg)
            else:
                messages.info(request, user_msg)

            return redirect('login')
    else:
        initial_data = {}
        target_email = verified_email or request.GET.get('email', '').strip()
        if target_email:
            initial_data['email'] = target_email
        form = StudentRegistrationForm(initial=initial_data, lock_email=is_google_verified)

    return render(request, 'core/register.html', {
        'form': form,
        'is_google_verified': is_google_verified,
        'verified_email': target_email
    })


# -------------------------------------------------------------
# 3. INCIDENT REPORTING & PHOTO EVIDENCE
# -------------------------------------------------------------

def _notify_admin_of_new_report(report):
    """Send an immediate SMTP email alert to ADMIN_NOTIFICATION_EMAIL (or active staff/superusers)
    when a new incident report is saved. Logs any SMTP error without interrupting report submission."""
    configured = (getattr(settings, 'ADMIN_NOTIFICATION_EMAIL', '') or '').strip()
    recipients = [addr.strip() for addr in configured.split(',') if addr.strip()]
    if not recipients:
        recipients = list(
            User.objects.filter(is_active=True)
            .filter(Q(is_superuser=True) | Q(is_staff=True))
            .exclude(email__isnull=True)
            .exclude(email='')
            .values_list('email', flat=True)
            .distinct()
        )
    if not recipients:
        logger.warning(
            "Admin notification skipped for Incident Report #%s: ADMIN_NOTIFICATION_EMAIL is unset and no active staff/superuser emails exist.",
            report.id,
        )
        return

    station_label = restroom_verified_label(report.location)
    reporter_name = report.user.get_full_name().strip() or report.user.username
    reporter_email = report.user.email or report.user.username
    ts = report.created_at or timezone.now()
    if timezone.is_aware(ts):
        ts = timezone.localtime(ts)
    timestamp_str = ts.strftime('%Y-%m-%d %I:%M %p %Z').strip()
    priority_label = 'URGENT / High Priority' if report.is_urgent else 'Normal'

    subject = f"[UA RESTROOMCARE] New Restroom Incident Report \u2013 {station_label}"
    body = (
        "A new restroom incident report has been submitted in UA RESTROOMCARE.\n\n"
        f"Report Reference: #{report.id}\n"
        f"Priority: {priority_label}\n"
        f"Verified Restroom Location: {station_label}\n"
        f"Issue Category: {report.category}\n"
        f"Detailed Description: {report.description}\n"
        f"Reporter: {reporter_name} ({reporter_email})\n"
        f"Timestamp: {timestamp_str}\n\n"
        "Review and manage this report in the Admin Control Center:\n"
        "https://ua-restroomcare.vercel.app\n"
    )
    from_email = getattr(settings, 'DEFAULT_FROM_EMAIL', None) or getattr(settings, 'EMAIL_HOST_USER', None) or None

    try:
        send_mail(
            subject=subject,
            message=body,
            from_email=from_email,
            recipient_list=recipients,
            fail_silently=False,
        )
    except Exception:
        logger.exception(
            "Failed to send Admin incident report notification email for Report #%s to %s",
            report.id,
            recipients,
        )


@login_required
def submit_report(request):
    """
    Incident Report Submission:
    - Restroom location is verified via official QR poster (?station= token or in-app Photo/Camera QR scanner).
    - User selects Issue Category (Plumbing, Cleanliness, Supplies, Damaged Fixtures, Other).
    - User inputs detailed description.
    - User attaches required photo evidence (enctype="multipart/form-data").
    - User toggles Urgent flag for high-priority incidents.
    """
    ensure_default_restrooms()
    active_qs = active_restrooms_qs().order_by('building', 'floor', 'room_number')
    verified_station = None
    station_error = ''

    def _station_payload(loc):
        return {
            'id': loc.pk,
            'name': restroom_display_name(loc),
            'label': restroom_verified_label(loc),
        }

    if request.method == 'POST':
        form = RestroomReportForm(request.POST, request.FILES)
        form.fields['location'].queryset = active_qs
        posted_loc_id = request.POST.get('location', '').strip()
        if posted_loc_id.isdigit():
            matched_loc = active_qs.filter(pk=int(posted_loc_id)).first()
            if matched_loc is not None:
                verified_station = _station_payload(matched_loc)

        if form.is_valid():
            location = form.cleaned_data['location']
            category = form.cleaned_data['category']
            is_urgent = form.cleaned_data['is_urgent']

            # Anti-Spam & Duplicate Checks
            allowed, error_msg, duplicate_report = check_rate_limit_and_duplicates(
                user=request.user,
                location=location,
                category=category,
                is_urgent=is_urgent,
                request=request
            )

            if not allowed:
                messages.error(request, error_msg)
                if duplicate_report:
                    messages.info(
                        request,
                        f"Active Incident #{duplicate_report.id} was already reported for this facility. "
                        f"Current status: '{duplicate_report.status}'."
                    )
                return render(request, 'core/submit_report.html', {
                    'form': form,
                    'locations': active_qs,
                    'verified_station': verified_station,
                    'station_error': station_error,
                })

            uploaded_photo = request.FILES.get('photo')
            photo_b64 = compress_image_to_base64(uploaded_photo) if uploaded_photo else ""
            if uploaded_photo:
                uploaded_photo.seek(0)

            report = form.save(commit=False)
            report.user = request.user
            report.photo_data = photo_b64
            try:
                report.save()
            except OSError:
                report.photo = None
                report.save()

            _notify_admin_of_new_report(report)

            log_audit_event(
                request.user,
                "Report Submitted",
                f"Incident Report #{report.id} submitted for {location} [{category}] (Urgent: {is_urgent}).",
                request
            )
            messages.success(
                request,
                f"Report #{report.id} submitted successfully! Maintenance personnel have been notified."
            )
            return redirect('dashboard')
        else:
            messages.error(request, "Please review the form. Ensure all required fields including photo evidence are provided.")
    else:
        initial = {}
        station_param = request.GET.get('station', '').strip()
        if station_param:
            loc = resolve_station_code(station_param)
            if loc is not None:
                initial['location'] = loc.pk
                verified_station = _station_payload(loc)
            else:
                station_error = QR_INVALID_MESSAGE
        form = RestroomReportForm(initial=initial)
        form.fields['location'].queryset = active_qs

    return render(request, 'core/submit_report.html', {
        'form': form,
        'locations': active_qs,
        'verified_station': verified_station,
        'station_error': station_error,
    })


@login_required
def dashboard(request):
    """
    User Dashboard:
    - Redirects admins to admin dashboard.
    - Students view their submitted report history and real-time resolution status.
    """
    if is_admin(request.user):
        return redirect('admin_dashboard')

    profile = getattr(request.user, 'profile', None)
    user_reports = (
        RestroomReport.objects.filter(user=request.user)
        .select_related('user', 'location')
        .defer('photo_data')
        .annotate(
            has_photo=Case(
                When(
                    (Q(photo_data__isnull=False) & ~Q(photo_data=''))
                    | (Q(photo__isnull=False) & ~Q(photo='')),
                    then=Value(True),
                ),
                default=Value(False),
                output_field=BooleanField(),
            )
        )
        .order_by('-created_at')
    )

    return render(request, 'core/user_dashboard.html', {
        'reports': user_reports,
        'profile': profile
    })


# -------------------------------------------------------------
# 4. MAINTENANCE MANAGEMENT & ADMINISTRATION
# -------------------------------------------------------------

@login_required
def admin_dashboard(request):
    """
    Admin Control Center:
    - Focused on KPI metrics and Incident Report Queue.
    - View and update report statuses with resolution or rejection notes.
    - View suspicious activity logs.
    """
    if not is_admin(request.user):
        log_audit_event(
            request.user,
            "Unauthorized Admin Access",
            "Non-admin user attempted to access the Admin Dashboard directly.",
            request
        )
        messages.error(request, "Access denied. Administrative privileges required.")
        return redirect('dashboard')

    reports = (
        RestroomReport.objects.select_related('user', 'location')
        .defer('photo_data')
        .annotate(
            has_photo=Case(
                When(
                    (Q(photo_data__isnull=False) & ~Q(photo_data=''))
                    | (Q(photo__isnull=False) & ~Q(photo='')),
                    then=Value(True),
                ),
                default=Value(False),
                output_field=BooleanField(),
            )
        )
        .order_by('-created_at')
    )
    report_counts = RestroomReport.objects.aggregate(
        total=Count('id'),
        pending=Count('id', filter=Q(status='Pending')),
        under_review=Count('id', filter=Q(status='Under Review')),
        in_progress=Count('id', filter=Q(status='In Progress')),
        resolved=Count('id', filter=Q(status='Resolved')),
        rejected=Count('id', filter=Q(status='Rejected')),
    )
    pending_students_count = UserProfile.objects.filter(is_verified=False).exclude(role='admin').count()

    stats = {
        **report_counts,
        'suspicious': SuspiciousActivityLog.objects.filter(reviewed=False).count(),
        'pending_registrations': pending_students_count,
    }

    return render(request, 'core/admin_dashboard.html', {
        'reports': reports,
        'stats': stats,
    })


@login_required
def qr_stations_view(request):
    """Admin Printable Restroom QR Stations: every active registry restroom with its protected report URL QR."""
    if not is_admin(request.user):
        messages.error(request, "Access denied. Administrative privileges required.")
        return redirect('dashboard')

    ensure_default_restrooms()
    locations = active_restrooms_qs().order_by('building', 'floor', 'room_number', 'gender')
    report_path = reverse('report_station')
    stations = [
        {
            'id': loc.pk,
            'name': restroom_display_name(loc),
            'building': loc.building,
            'floor': loc.floor,
            'gender': loc.gender,
            'payload': build_qr_url(request, loc, path=report_path),
        }
        for loc in locations
    ]
    return render(request, 'core/qr_stations.html', {
        'stations': stations,
        'gender_choices': [c[0] for c in RestroomLocation._meta.get_field('gender').choices],
    })


@login_required
def add_custom_restroom_qr(request):
    """Admin quick-generator: persists (or reactivates) a RestroomLocation and returns to the QR grid."""
    if not is_admin(request.user):
        messages.error(request, "Access denied. Administrative privileges required.")
        return redirect('dashboard')
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    raw_name = re.sub(r'\s+', ' ', request.POST.get('building_floor', '')).strip()
    gender = request.POST.get('restroom_type', '').strip()
    valid_genders = [c[0] for c in RestroomLocation._meta.get_field('gender').choices]

    if not raw_name or gender not in valid_genders:
        messages.error(request, "Please enter a Building / Floor Name and choose a Restroom Type.")
        return redirect('qr_stations')

    building, floor = raw_name, 'Restroom'
    for sep in (' \u2013 ', ' \u2014 ', ' - '):
        if sep in raw_name:
            building, floor = [p.strip() for p in raw_name.split(sep, 1)]
            break
    building, floor = building[:100], (floor or 'Restroom')[:50]

    # Reactivate an archived matching station if present, otherwise create a new active station
    existing_active = active_restrooms_qs().filter(
        building__iexact=building, floor__iexact=floor, gender=gender
    ).first()
    if existing_active is not None:
        loc, created = existing_active, False
    else:
        archived_match = RestroomLocation.objects.filter(
            building__iexact=building,
            floor__iexact=floor,
            gender=gender,
            room_number__endswith=QR_ARCHIVED_SUFFIX,
        ).first()
        if archived_match is not None:
            archived_match.room_number = archived_match.room_number[:-len(QR_ARCHIVED_SUFFIX)] or 'CUSTOM'
            archived_match.save(update_fields=['room_number'])
            loc, created = archived_match, True
        else:
            loc = RestroomLocation.objects.create(
                building=building, floor=floor, room_number='CUSTOM', gender=gender
            )
            created = True

    if created:
        log_audit_event(
            request.user,
            "Restroom QR Created",
            f"Added custom restroom QR station: {restroom_display_name(loc)} (ID {loc.pk}).",
            request,
        )
        messages.success(request, f"QR station created: {restroom_display_name(loc)}.")
    else:
        messages.info(request, f"A QR station already exists for {restroom_display_name(loc)}.")
    return redirect(f"{reverse('qr_stations')}?focus={loc.pk}")


@login_required
def delete_restroom_qr(request, loc_id):
    """Admin removal of a QR station from the active registry without deleting or breaking historical reports."""
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    if not is_admin(request.user):
        if is_ajax:
            return JsonResponse({'ok': False, 'error': "Access denied. Administrative privileges required."}, status=403)
        messages.error(request, "Access denied. Administrative privileges required.")
        return redirect('dashboard')
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    loc = get_object_or_404(active_restrooms_qs(), pk=loc_id)
    station_name = restroom_display_name(loc)
    archive_restroom_location(loc)

    log_audit_event(
        request.user,
        "Restroom QR Removed",
        f"Removed QR station from active registry (historical reports preserved): {station_name} (ID {loc.pk}).",
        request,
    )
    msg = f"QR station removed: {station_name}."
    if is_ajax:
        return JsonResponse({'ok': True, 'id': loc.pk, 'name': station_name, 'message': msg})
    messages.info(request, msg)
    return redirect('qr_stations')


@login_required
def qr_verify_view(request):
    """Scanner endpoint: validates a decoded QR URL or legacy UARC payload against the active restroom registry."""
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    parsed = parse_qr_payload(request.POST.get('payload', ''))
    if parsed is None:
        return JsonResponse({'ok': False, 'error': QR_INVALID_MESSAGE}, status=400)

    loc, category = parsed
    return JsonResponse({
        'ok': True,
        'location_id': loc.pk,
        'name': restroom_display_name(loc),
        'label': restroom_verified_label(loc),
        'category': category,
    })


@login_required
def security_flags_view(request):
    """
    Dedicated Suspicious Activity & Security Log page (/control-center/security-flags/):
    - Lists every unreviewed security flag with a Mark Reviewed action.
    """
    if not is_admin(request.user):
        log_audit_event(
            request.user,
            "Unauthorized Admin Access",
            "Non-admin user attempted to access the Security Flags page directly.",
            request
        )
        messages.error(request, "Access denied. Administrative privileges required.")
        return redirect('dashboard')

    suspicious_logs = list(
        SuspiciousActivityLog.objects.filter(reviewed=False).select_related('user').order_by('-flagged_at')
    )
    return render(request, 'core/security_flags.html', {
        'suspicious_logs': suspicious_logs,
        'unreviewed_count': len(suspicious_logs),
    })


@login_required
def admin_verifications_view(request):
    """
    Dedicated Student Identity Verifications Portal (/verifications/):
    - Front & Back ID Card review with Dual-ID inspection modals.
    - Approve / Reject student identity registration workflows.
    """
    if not is_admin(request.user):
        messages.error(request, "Access Denied: Administrative privileges required.")
        return redirect('dashboard')

    # All unverified Student AND Teacher/Faculty registrations (no role='student' filter); admins excluded.
    pending_students = list(
        UserProfile.objects.filter(is_verified=False)
        .exclude(role='admin')
        .select_related('user')
        .defer('id_picture_data', 'id_picture_back_data')
        .annotate(
            has_front_id=Case(
                When(
                    (Q(id_picture_data__isnull=False) & ~Q(id_picture_data=''))
                    | (Q(id_picture__isnull=False) & ~Q(id_picture='')),
                    then=Value(True),
                ),
                default=Value(False),
                output_field=BooleanField(),
            ),
            has_back_id=Case(
                When(
                    (Q(id_picture_back_data__isnull=False) & ~Q(id_picture_back_data=''))
                    | (Q(id_picture_back__isnull=False) & ~Q(id_picture_back='')),
                    then=Value(True),
                ),
                default=Value(False),
                output_field=BooleanField(),
            ),
        )
        .order_by('-user__date_joined')
    )
    pending_duplicates = list(
        DuplicateRegistrationRequest.objects.filter(status='pending')
        .select_related('existing_user', 'existing_user__profile')
        .defer('id_picture_data', 'id_picture_back_data')
        .annotate(
            has_front_id=Case(
                When(Q(id_picture_data__isnull=False) & ~Q(id_picture_data=''), then=Value(True)),
                default=Value(False),
                output_field=BooleanField(),
            ),
            has_back_id=Case(
                When(Q(id_picture_back_data__isnull=False) & ~Q(id_picture_back_data=''), then=Value(True)),
                default=Value(False),
                output_field=BooleanField(),
            ),
        )
        .order_by('-created_at')
    )
    return render(request, 'core/verifications.html', {
        'pending_students': pending_students,
        'pending_duplicates': pending_duplicates,
        'pending_count': len(pending_students) + len(pending_duplicates),
    })


@login_required
def verify_duplicate(request, req_id, action):
    """
    Admin disposition of a flagged DUPLICATE ACCOUNT ATTEMPT:
    - approve: authorizes account replacement/reset using newly verified credentials & ID cards,
      logs audit event, and sends @ua.edu.ph confirmation email.
    - reject: discards duplicate attempt while keeping original account untouched,
      logs audit event (plus SuspiciousActivityLog if repeated), and notifies @ua.edu.ph owner.
    """
    if not is_admin(request.user):
        messages.error(request, "Access Denied: Administrative privileges required.")
        return redirect('dashboard')

    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    dup = get_object_or_404(
        DuplicateRegistrationRequest.objects.select_related('existing_user'),
        id=req_id,
        status='pending',
    )
    existing_user = dup.existing_user
    existing_profile, _ = UserProfile.objects.get_or_create(
        user=existing_user,
        defaults={'role': dup.submitted_role},
    )
    target_email = existing_user.email or dup.submitted_email

    if action == 'approve':
        existing_user.first_name = dup.submitted_first_name
        existing_user.last_name = dup.submitted_last_name
        existing_user.password = dup.submitted_password_hash
        existing_user.is_active = True

        # Update email/username safely only if no other user owns it
        if not User.objects.exclude(pk=existing_user.pk).filter(
            Q(email__iexact=dup.submitted_email) | Q(username__iexact=dup.submitted_email)
        ).exists():
            existing_user.email = dup.submitted_email
            existing_user.username = dup.submitted_email
        existing_user.save()

        existing_profile.role = dup.submitted_role
        existing_profile.is_verified = True
        if dup.submitted_phone_number:
            existing_profile.phone_number = dup.submitted_phone_number
        if dup.id_picture_data:
            existing_profile.id_picture_data = dup.id_picture_data
        if dup.id_picture_back_data:
            existing_profile.id_picture_back_data = dup.id_picture_back_data
        if dup.submitted_student_id and not UserProfile.objects.exclude(pk=existing_profile.pk).filter(
            student_id=dup.submitted_student_id
        ).exists():
            existing_profile.student_id = dup.submitted_student_id
        existing_profile.save()

        dup.status = 'approved'
        dup.save(update_fields=['status'])

        log_audit_event(
            request.user,
            "Duplicate Account Approved",
            f"Authorized account replacement/reset for {existing_user.email} (Duplicate Request #{dup.id}, ID: {dup.submitted_student_id}).",
            request,
        )
        send_institutional_security_email(
            existing_user.email,
            "UA RESTROOMCARE — Account Replacement Approved",
            (
                f"Hello {existing_user.get_full_name() or existing_user.email},\n\n"
                "An administrator has verified your dual-sided University ID and approved your account "
                "replacement/credential update on UA RESTROOMCARE. Your account is active and ready to sign in.\n\n"
                "If you did not request this change, please contact Campus Administration immediately."
            ),
        )
        messages.success(
            request,
            f"Approved account replacement for '{existing_user.email}'. Credentials updated and confirmation sent."
        )

    elif action == 'reject':
        dup.status = 'rejected'
        dup.save(update_fields=['status'])

        log_audit_event(
            request.user,
            "Duplicate Account Rejected",
            f"Blocked duplicate registration attempt #{dup.id} targeting {target_email} "
            f"(Submitted email: {dup.submitted_email}, ID: {dup.submitted_student_id}). Original account untouched.",
            request,
        )

        repeat_count = DuplicateRegistrationRequest.objects.filter(
            Q(existing_user=existing_user) | (Q(ip_address=dup.ip_address) if dup.ip_address else Q(pk=dup.pk))
        ).count()
        if repeat_count >= 2:
            SuspiciousActivityLog.objects.create(
                user=existing_user,
                reason=f"Blocked repeated duplicate registration attempt #{dup.id} ({repeat_count} total) targeting '{target_email}'.",
                ip_address=dup.ip_address,
            )

        send_institutional_security_email(
            target_email,
            "UA RESTROOMCARE — Security Alert: Blocked Duplicate Registration Attempt",
            (
                f"Hello {existing_user.get_full_name() or target_email},\n\n"
                "Campus Administration has blocked an unauthorized or duplicate registration attempt that used "
                "your University of the Assumption account details. Your existing verified account remains safe "
                "and completely unchanged.\n\n"
                "No action is required unless you need to update your password."
            ),
        )
        messages.warning(
            request,
            f"Rejected duplicate registration attempt for '{target_email}'. Original verified account remains untouched."
        )

    return redirect('admin_verifications')


@login_required
def verify_student(request, profile_id, action):
    """
    Admin verification of pending student registrations:
    - Approve: sets is_verified=True, user.is_active=True, logs audit trail.
    - Reject: deletes the student registration record, logs audit trail.
    """
    if not is_admin(request.user):
        messages.error(request, "Access Denied: Administrative privileges required.")
        return redirect('dashboard')

    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    target_profile = get_object_or_404(UserProfile.objects.select_related('user'), id=profile_id)
    student_user = target_profile.user
    student_name = student_user.get_full_name() or student_user.username
    student_id_no = target_profile.student_id or 'N/A'
    role_label = 'Faculty' if target_profile.role == 'professor' else 'Student'

    if action == 'approve':
        target_profile.is_verified = True
        student_user.is_active = True
        student_user.save()
        target_profile.save()

        log_audit_event(
            request.user,
            "Student Approved",
            f"Approved student account: {student_name} (ID: {student_id_no}, Email: {student_user.email})",
            request
        )
        messages.success(request, f"{role_label} account for '{student_name}' has been verified and activated.")

    elif action == 'reject':
        log_audit_event(
            request.user,
            "Student Rejected",
            f"Rejected and deleted student registration for: {student_name} (ID: {student_id_no}, Email: {student_user.email})",
            request
        )
        student_user.delete()
        messages.warning(request, f"{role_label} registration for '{student_name}' has been rejected and permanently removed.")

    # Redirect back to referring page (Verifications or Admin Dashboard)
    next_url = request.POST.get('next')
    if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return redirect(next_url)
    return redirect('admin_verifications')


def _notify_reporter_of_resolution(report):
    """Send an automated email to the reporting Student/Faculty member's @ua.edu.ph address
    when an Admin transitions their incident report to Resolved. Logs SMTP errors without crashing."""
    user = getattr(report, 'user', None)
    recipient_email = (getattr(user, 'email', '') or '').strip()
    if not recipient_email and user and '@' in (user.username or ''):
        recipient_email = user.username.strip()
    if not recipient_email or not recipient_email.lower().endswith('@ua.edu.ph'):
        logger.warning(
            "User resolution email skipped for Incident Report #%s: reporter has no registered @ua.edu.ph email.",
            report.id,
        )
        return

    station_label = restroom_verified_label(report.location)
    reporter_name = (user.get_full_name().strip() if user else '') or (user.username if user else 'Student/Faculty')
    ts = report.updated_at or timezone.now()
    if timezone.is_aware(ts):
        ts = timezone.localtime(ts)
    resolved_at_str = ts.strftime('%Y-%m-%d %I:%M %p %Z').strip()
    remarks = (report.resolution_notes or '').strip()
    remarks_line = f"Admin Resolution Remarks: {remarks}\n" if remarks else ""

    subject = f"[UA RESTROOMCARE] Your Restroom Incident Report Has Been Resolved \u2013 {station_label}"
    body = (
        f"Hello {reporter_name},\n\n"
        "Good news! Your campus restroom incident report has been resolved by our facilities team.\n\n"
        f"Report Reference: #{report.id}\n"
        f"Verified Restroom Location: {station_label}\n"
        f"Issue Category: {report.category}\n"
        "Status: Resolved\n"
        f"Resolution Date/Time: {resolved_at_str}\n"
        f"{remarks_line}\n"
        "You can sign in to view the full update in your portal:\n"
        "https://ua-restroomcare.vercel.app\n\n"
        "Thank you for helping keep University of the Assumption restrooms clean and safe.\n"
        "- UA RESTROOMCARE Facilities Team\n"
    )
    from_email = getattr(settings, 'DEFAULT_FROM_EMAIL', None) or getattr(settings, 'EMAIL_HOST_USER', None) or None

    try:
        send_mail(
            subject=subject,
            message=body,
            from_email=from_email,
            recipient_list=[recipient_email],
            fail_silently=False,
        )
    except Exception:
        logger.exception(
            "Failed to send User resolution email notification for Report #%s to %s",
            report.id,
            recipient_email,
        )


@login_required
def update_report_status(request, report_id):
    """
    Admin status update with resolution / rejection notes:
    - Allows setting status to Pending, Under Review, In Progress, Resolved, or Rejected.
    - Attaches resolution or rejection notes.
    - Logs status updates to AuditLog.
    - Sends a one-time resolution email to the reporter when transitioning to Resolved.
    """
    if not is_admin(request.user):
        messages.error(request, "Access Denied.")
        return redirect('dashboard')

    report = get_object_or_404(RestroomReport.objects.select_related('user', 'location'), id=report_id)

    if request.method == 'POST':
        new_status = request.POST.get('status')
        resolution_notes = request.POST.get('resolution_notes', '').strip()

        old_status = report.status
        report.status = new_status
        if resolution_notes:
            report.resolution_notes = resolution_notes
            if new_status == 'Rejected':
                report.rejection_reason = resolution_notes

        report.save()

        if new_status == 'Resolved' and old_status != 'Resolved':
            _notify_reporter_of_resolution(report)

        notes_summary = f" Notes: '{resolution_notes}'" if resolution_notes else ""
        log_audit_event(
            request.user,
            "Report Status Update",
            f"Incident #{report.id} at {report.location} status changed from '{old_status}' to '{new_status}'.{notes_summary}",
            request
        )
        messages.success(request, f"Report #{report.id} status successfully updated to '{new_status}'.")

    return redirect('admin_dashboard')


@login_required
def mark_suspicious_reviewed(request, log_id):
    """Allows admin to mark suspicious activity log entries as reviewed."""
    if not is_admin(request.user):
        messages.error(request, "Access Denied.")
        return redirect('dashboard')

    log_entry = get_object_or_404(SuspiciousActivityLog, id=log_id)
    log_entry.reviewed = True
    log_entry.save()

    log_audit_event(
        request.user,
        "Security Review",
        f"Marked suspicious log #{log_entry.id} as reviewed.",
        request
    )
    messages.success(request, f"Suspicious activity entry #{log_id} marked as reviewed.")
    return redirect('security_flags')


@login_required
def audit_logs_view(request):
    """
    Audit Logs tracking:
    - User authentication (login, logout, failed logins, admin logins)
    - Report creations
    - Student approvals & rejections
    - Status updates with resolution notes
    """
    if not is_admin(request.user):
        messages.error(request, "Access Denied: Administrative privileges required.")
        return redirect('dashboard')

    search_query = request.GET.get('q', '').strip()
    logs_qs = AuditLog.objects.select_related('actor', 'actor__profile').order_by('-timestamp', '-id')

    if search_query:
        logs_qs = logs_qs.filter(
            Q(action__icontains=search_query) |
            Q(details__icontains=search_query) |
            Q(actor__username__icontains=search_query) |
            Q(ip_address__icontains=search_query)
        )

    logs = logs_qs[:150]
    return render(request, 'core/audit_logs.html', {'logs': logs, 'search_query': search_query})


# -------------------------------------------------------------
# 5. ACCOUNT RECOVERY (REGISTERED @ua.edu.ph EMAIL OTP — STRICT 2-MINUTE EXPIRY)
# -------------------------------------------------------------

OTP_TTL_SECONDS = 120
OTP_MAX_ATTEMPTS = 5
OTP_HOURLY_LIMIT = 5
OTP_SESSION_KEY = 'email_otp_reset'


def _hash_otp_code(user_id, otp_code, issued_at):
    payload = f"{settings.SECRET_KEY}:{user_id}:{otp_code}:{issued_at}".encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _issue_email_otp(request, user, email, audit_action="Password Reset OTP Requested"):
    """Generate a cryptographically random 6-digit OTP valid for strictly 120 seconds,
    store its salted hash in the signed session, enforce hourly rate limit, and email it
    to the registered @ua.edu.ph address. When `user` is None (unregistered email) a decoy
    session is created and nothing is sent, so responses never reveal account existence."""
    ip = get_client_ip(request)
    one_hour_ago = timezone.now() - datetime.timedelta(hours=1)
    recent_requests = AuditLog.objects.filter(
        action__in=["Password Reset OTP Requested", "Password Reset OTP Resent"],
        timestamp__gte=one_hour_ago,
    ).filter(Q(actor=user) | (Q(ip_address=ip) if ip else Q(actor=user))).count()

    if user is not None and recent_requests >= OTP_HOURLY_LIMIT:
        SuspiciousActivityLog.objects.create(
            user=user,
            reason=f"Email OTP password reset rate limit exceeded ({recent_requests + 1} requests/hr).",
            ip_address=ip,
        )
        log_audit_event(
            user,
            "OTP Rate Limit Violation",
            f"Blocked email OTP request for {mask_email_address(email)} after exceeding hourly limit.",
            request,
        )
        return False, "Too many OTP requests in the last hour. Please wait before trying again."

    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    issued_at = int(time.time())
    expires_at = issued_at + OTP_TTL_SECONDS
    user_id = user.pk if user is not None else 0

    request.session[OTP_SESSION_KEY] = {
        'user_id': user_id,
        'email': email,
        'otp_hash': _hash_otp_code(user_id, otp_code, issued_at),
        'issued_at': issued_at,
        'expires_at': expires_at,
        'attempts': 0,
    }
    request.session.modified = True

    if user is not None:
        send_email_otp(user, email, otp_code)
        log_audit_event(
            user,
            audit_action,
            f"6-digit email OTP dispatched to {mask_email_address(email)} (valid for 120 seconds).",
            request,
        )
    return True, None


def _find_recoverable_user(email):
    """Resolve a registered, non-admin Student/Faculty account by @ua.edu.ph email."""
    user = User.objects.filter(email__iexact=email).select_related('profile').first()
    if user is None or is_admin(user):
        return None
    return user


def password_reset_otp_request_view(request):
    """Step 1: Enter registered @ua.edu.ph email to receive a 2-minute 6-digit OTP by email."""
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        form = EmailOTPRequestForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            user = _find_recoverable_user(email)
            if user is None:
                log_audit_event(
                    None,
                    "Failed Password Reset OTP Request",
                    f"No registered Student/Faculty account matched email {mask_email_address(email)}.",
                    request,
                    username=mask_email_address(email),
                    role='unregistered',
                )
            ok, err = _issue_email_otp(request, user, email, "Password Reset OTP Requested")
            if not ok:
                messages.error(request, err)
            else:
                # Identical feedback for registered and unregistered emails (no account enumeration).
                messages.info(
                    request,
                    f"OTP sent to {mask_email_address(email)}. "
                    "It expires in 2 minutes (120 seconds)."
                )
                return redirect('password_reset_verify')
    else:
        form = EmailOTPRequestForm()

    return render(request, 'core/password_reset.html', {'form': form})


def password_reset_otp_verify_view(request):
    """Step 2: Verify 6-digit email OTP strictly within 120 seconds and set a new password."""
    if request.user.is_authenticated:
        return redirect('dashboard')

    otp_state = request.session.get(OTP_SESSION_KEY)
    if not otp_state or 'user_id' not in otp_state:
        messages.info(request, "Please enter your registered @ua.edu.ph email to request a new 6-digit OTP.")
        return redirect('password_reset')

    now = int(time.time())
    expires_at = int(otp_state.get('expires_at', 0))
    remaining_seconds = max(0, expires_at - now)
    masked_email = mask_email_address(otp_state.get('email', ''))

    if request.method == 'POST':
        form = PhoneOTPVerifyResetForm(request.POST)
        # Strict 120-second expiration check BEFORE accepting any OTP submission
        if now > expires_at or not otp_state.get('otp_hash'):
            otp_state['otp_hash'] = ''
            request.session[OTP_SESSION_KEY] = otp_state
            request.session.modified = True
            target_user = User.objects.filter(pk=otp_state.get('user_id')).first()
            log_audit_event(
                target_user,
                "Password Reset OTP Expired",
                f"Rejected expired email OTP submission for {masked_email} after 120-second window.",
                request,
            )
            messages.error(request, "OTP expired after 2 minutes. Please request a new code.")
            return render(request, 'core/password_reset_otp_verify.html', {
                'form': form,
                'masked_email': masked_email,
                'remaining_seconds': 0,
                'is_expired': True,
            })

        if form.is_valid():
            submitted_code = form.cleaned_data['otp_code']
            expected_hash = _hash_otp_code(
                otp_state['user_id'],
                submitted_code,
                otp_state.get('issued_at', 0),
            )
            if not hmac.compare_digest(expected_hash, otp_state['otp_hash']):
                otp_state['attempts'] = int(otp_state.get('attempts', 0)) + 1
                if otp_state['attempts'] >= OTP_MAX_ATTEMPTS:
                    otp_state['otp_hash'] = ''
                    otp_state['expires_at'] = now - 1
                    remaining_seconds = 0
                    messages.error(
                        request,
                        "Maximum OTP verification attempts reached. Please request a new 6-digit code."
                    )
                else:
                    form.add_error('otp_code', "Invalid 6-digit verification code. Please check your email and try again.")
                request.session[OTP_SESSION_KEY] = otp_state
                request.session.modified = True
            else:
                target_user = get_object_or_404(User, pk=otp_state['user_id'])
                target_user.set_password(form.cleaned_data['new_password'])
                target_user.save()
                # Immediately invalidate used OTP
                request.session.pop(OTP_SESSION_KEY, None)
                request.session.modified = True
                log_audit_event(
                    target_user,
                    "Password Reset Completed (Email OTP)",
                    f"User '{target_user.email or target_user.username}' reset their password via 120-second email OTP.",
                    request,
                )
                messages.success(
                    request,
                    "Password reset successful! You may now sign in with your new password."
                )
                return redirect('login')
    else:
        form = PhoneOTPVerifyResetForm()

    return render(request, 'core/password_reset_otp_verify.html', {
        'form': form,
        'masked_email': masked_email,
        'remaining_seconds': remaining_seconds,
        'is_expired': remaining_seconds <= 0 or not otp_state.get('otp_hash'),
    })


def password_reset_otp_resend_view(request):
    """Resend a fresh 6-digit email OTP once the strict 120-second cooldown window expires."""
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    otp_state = request.session.get(OTP_SESSION_KEY)
    if not otp_state or 'user_id' not in otp_state or not otp_state.get('email'):
        messages.info(request, "Session expired. Please enter your registered @ua.edu.ph email again.")
        return redirect('password_reset')

    now = int(time.time())
    expires_at = int(otp_state.get('expires_at', 0))
    if now < expires_at and otp_state.get('otp_hash'):
        wait_secs = expires_at - now
        messages.warning(request, f"Please wait {wait_secs}s before requesting a new OTP code.")
        return redirect('password_reset_verify')

    target_user = User.objects.filter(pk=otp_state['user_id']).first()  # None for decoy (unregistered) sessions

    ok, err = _issue_email_otp(request, target_user, otp_state['email'], "Password Reset OTP Resent")
    if not ok:
        messages.error(request, err)
    else:
        messages.info(
            request,
            f"A new OTP was sent to {mask_email_address(otp_state['email'])}. "
            "Valid for 2 minutes (120 seconds)."
        )
    return redirect('password_reset_verify')


class CustomPasswordResetView(PasswordResetView):
    template_name = 'core/password_reset.html'
    form_class = InstitutionalPasswordResetForm
    email_template_name = 'core/password_reset_email.html'
    subject_template_name = 'core/password_reset_subject.txt'
    success_url = reverse_lazy('password_reset_done')

    def form_valid(self, form):
        email = form.cleaned_data['email']
        log_audit_event(
            None,
            "Password Reset Requested",
            f"Password reset link requested for institutional email: {email}",
            self.request
        )
        return super().form_valid(form)


class CustomPasswordResetDoneView(PasswordResetDoneView):
    template_name = 'core/password_reset_done.html'


class CustomPasswordResetConfirmView(PasswordResetConfirmView):
    template_name = 'core/password_reset_confirm.html'
    success_url = reverse_lazy('password_reset_complete')

    def form_valid(self, form):
        user = form.user
        log_audit_event(
            user,
            "Password Reset Completed",
            f"User '{user.username}' successfully reset their account password.",
            self.request
        )
        return super().form_valid(form)


class CustomPasswordResetCompleteView(PasswordResetCompleteView):
    template_name = 'core/password_reset_complete.html'
