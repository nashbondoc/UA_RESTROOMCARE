from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import datetime
import re

class UserProfile(models.Model):
    ROLE_CHOICES = (
        ('student', 'Student'),
        ('professor', 'Professor/Teacher'),
        ('admin', 'Administrator/Authorized Personnel'),
    )
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='student', db_index=True)
    department = models.CharField(max_length=100, blank=True, null=True)
    
    # Student ID Verification Fields (Front: Photo/Name, Back: ID Number/Barcode)
    student_id = models.CharField(max_length=50, blank=True, null=True, unique=True)
    phone_number = models.CharField(max_length=20, blank=True, null=True, db_index=True)
    id_picture = models.ImageField(upload_to='student_ids/', blank=True, null=True)  # Front
    id_picture_back = models.ImageField(upload_to='student_ids/', blank=True, null=True)  # Back
    id_picture_data = models.TextField(blank=True, null=True)  # Base64 Data URI (Front)
    id_picture_back_data = models.TextField(blank=True, null=True)  # Base64 Data URI (Back)
    is_verified = models.BooleanField(default=False, db_index=True)

    @property
    def id_picture_front(self):
        return self.id_picture

    @property
    def id_front_url(self):
        if self.id_picture_data:
            return self.id_picture_data
        try:
            if self.id_picture and hasattr(self.id_picture, 'url'):
                return self.id_picture.url
        except Exception:
            pass
        return ""

    @property
    def id_back_url(self):
        if self.id_picture_back_data:
            return self.id_picture_back_data
        try:
            if self.id_picture_back and hasattr(self.id_picture_back, 'url'):
                return self.id_picture_back.url
        except Exception:
            pass
        return ""

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


class RestroomLocation(models.Model):
    building = models.CharField(max_length=100)
    floor = models.CharField(max_length=50)
    room_number = models.CharField(max_length=50)
    gender = models.CharField(max_length=20, choices=[('Male', 'Male'), ('Female', 'Female'), ('All-Gender', 'All-Gender')])

    def __str__(self):
        return f"{self.building} - Floor {self.floor} ({self.room_number}) [{self.gender}]"


class RestroomReport(models.Model):
    CATEGORY_CHOICES = (
        ('Plumbing', 'Plumbing'),
        ('Cleanliness', 'Cleanliness'),
        ('Supplies', 'Supplies'),
        ('Damaged Fixtures', 'Damaged Fixtures'),
        ('Other', 'Other'),
        # Backward compatibility choices for existing records
        ('cleanliness', 'Cleanliness Issue'),
        ('water_soap', 'Lack of Water / Soap'),
        ('odor', 'Unpleasant Odor'),
        ('damaged_faucet', 'Damaged Faucet / Sink'),
        ('damaged_toilet', 'Damaged Toilet / Flush'),
        ('damaged_door', 'Damaged Door / Lock'),
        ('damaged_light', 'Lighting Issue'),
        ('damaged_mirror', 'Damaged Mirror / Wall'),
        ('other', 'Other Safety or Facility Concern'),
    )

    STATUS_CHOICES = (
        ('Pending', 'Pending'),
        ('Under Review', 'Under Review'),
        ('In Progress', 'In Progress'),
        ('Resolved', 'Resolved'),
        ('Rejected', 'Rejected'),
        ('Verified', 'Verified'),
    )

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reports')
    location = models.ForeignKey(RestroomLocation, on_delete=models.CASCADE, related_name='reports')
    category = models.CharField(max_length=50, choices=CATEGORY_CHOICES)
    description = models.TextField()
    photo = models.ImageField(upload_to='report_photos/', blank=True, null=True)
    photo_data = models.TextField(blank=True, null=True)  # Base64 Data URI
    is_urgent = models.BooleanField(default=False)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='Pending', db_index=True)
    rejection_reason = models.TextField(blank=True, null=True)
    resolution_notes = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def photo_url(self):
        if self.photo_data:
            return self.photo_data
        try:
            if self.photo and hasattr(self.photo, 'url'):
                return self.photo.url
        except Exception:
            pass
        return ""

    def __str__(self):
        return f"Report #{self.id} - {self.location} ({self.status})"


class AuditLog(models.Model):
    actor = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=255)
    details = models.TextField(blank=True, null=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    # `details` is stored as "[user=<name>|role=<role>] <text>" by core.utils.log_audit_event so every
    # entry (including failed sign-ins by anonymous visitors) records who and in what role.
    _PREFIX_RE = re.compile(r'^\[user=(?P<user>.*?)\|role=(?P<role>.*?)\]\s?(?P<text>.*)$', re.S)

    def _parsed(self):
        match = self._PREFIX_RE.match(self.details or '')
        if match:
            return match.group('user'), match.group('role'), match.group('text')
        fallback_user = self.actor.username if self.actor else 'anonymous'
        return fallback_user, 'unknown', self.details or ''

    @property
    def logged_username(self):
        return self._parsed()[0]

    @property
    def logged_role(self):
        return self._parsed()[1]

    @property
    def clean_details(self):
        return self._parsed()[2]

    def __str__(self):
        actor_name = self.actor.username if self.actor else "System"
        return f"[{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] {actor_name}: {self.action}"


class SuspiciousActivityLog(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    reason = models.CharField(max_length=255)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    flagged_at = models.DateTimeField(auto_now_add=True, db_index=True)
    reviewed = models.BooleanField(default=False, db_index=True)

    def __str__(self):
        username = self.user.username if self.user else "Unauthenticated"
        return f"Flagged User: {username} - {self.reason}"


class StoredFile(models.Model):
    """Binary upload (ID card / incident photo) persisted in the database for serverless hosting."""
    name = models.CharField(max_length=255, unique=True)
    content = models.BinaryField()
    content_type = models.CharField(max_length=100, default='application/octet-stream')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class DuplicateRegistrationRequest(models.Model):
    """Stores a flagged duplicate registration attempt for manual Admin review without altering the existing account."""
    STATUS_CHOICES = (
        ('pending', 'Pending'),
        ('approved', 'Approved'),
        ('rejected', 'Rejected'),
    )
    existing_user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='duplicate_requests')
    match_reason = models.CharField(max_length=50, default='email')  # 'email', 'student_id', or 'both'
    submitted_role = models.CharField(max_length=20, choices=UserProfile.ROLE_CHOICES, default='student')
    submitted_first_name = models.CharField(max_length=30)
    submitted_last_name = models.CharField(max_length=30)
    submitted_email = models.EmailField()
    submitted_student_id = models.CharField(max_length=50)
    submitted_phone_number = models.CharField(max_length=20, blank=True, null=True)
    submitted_password_hash = models.CharField(max_length=255)
    id_picture_data = models.TextField(blank=True, null=True)
    id_picture_back_data = models.TextField(blank=True, null=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending', db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    @property
    def submitted_full_name(self):
        full = f"{self.submitted_first_name} {self.submitted_last_name}".strip()
        return full or self.submitted_email

    def __str__(self):
        return f"Duplicate Attempt #{self.id} for {self.existing_user.email} ({self.status})"