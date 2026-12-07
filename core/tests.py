import io
from unittest.mock import patch, MagicMock
from PIL import Image
from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile

from core.models import (
    RestroomLocation,
    RestroomReport,
    UserProfile,
    AuditLog,
    SuspiciousActivityLog,
    StoredFile,
    DuplicateRegistrationRequest,
)


def create_test_image(name='test.jpg'):
    file = io.BytesIO()
    image = Image.new('RGB', (100, 100), color=(73, 109, 137))
    image.save(file, 'jpeg')
    file.seek(0)
    return SimpleUploadedFile(name, file.read(), content_type='image/jpeg')


class UARestroomCareSystemTests(TestCase):
    def setUp(self):
        self.client = Client()

        # Create Admin User
        self.admin_user = User.objects.create_superuser(
            username='admin_boss',
            email='admin@ua.edu.ph',
            password='Password123!'
        )
        UserProfile.objects.create(
            user=self.admin_user,
            role='admin',
            is_verified=True
        )

        # Create Active Verified Student User
        self.student_user = User.objects.create_user(
            username='student_john',
            first_name='John',
            last_name='Doe',
            email='john.doe@ua.edu.ph',
            password='Password123!'
        )
        self.student_profile = UserProfile.objects.create(
            user=self.student_user,
            role='student',
            student_id='2024-00123',
            is_verified=True
        )

        # Create Restroom Location
        self.location = RestroomLocation.objects.create(
            building='Main Academic Hall',
            floor='2nd Floor',
            room_number='MAH-204',
            gender='Female'
        )

    # -------------------------------------------------------------
    # 1. AUTHENTICATION & PORTAL ACCESS TESTS
    # -------------------------------------------------------------

    def test_admin_portal_login_success(self):
        """Admin can access dedicated admin portal and gets redirected to admin dashboard."""
        response = self.client.post(reverse('admin_login'), {
            'username': 'admin_boss',
            'password': 'Password123!'
        })
        self.assertRedirects(response, reverse('admin_dashboard'))

    def test_student_blocked_from_admin_portal(self):
        """When a student tries to log in through the Admin Portal, access is blocked and logged."""
        response = self.client.post(reverse('admin_login'), {
            'username': 'student_john',
            'password': 'Password123!'
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Access Denied: This portal is strictly restricted")
        
        # Verify SuspiciousActivityLog entry was recorded
        self.assertTrue(
            SuspiciousActivityLog.objects.filter(
                user=self.student_user,
                reason__icontains="Blocked student attempt to login via Dedicated Admin Portal"
            ).exists()
        )

    def test_admin_blocked_from_student_portal_redirects_to_admin_portal(self):
        """When an Admin attempts to log in through the Student Portal, they are blocked and redirected to Admin Portal."""
        response = self.client.post(reverse('login'), {
            'username': 'admin_boss',
            'password': 'Password123!'
        })
        self.assertRedirects(response, reverse('admin_login'))

        follow_response = self.client.post(reverse('login'), {
            'username': 'admin_boss',
            'password': 'Password123!'
        }, follow=True)
        self.assertContains(follow_response, "Administrative accounts must log in through the official Admin Portal.")
        self.assertFalse(follow_response.wsgi_request.user.is_authenticated)

    def test_student_login_via_main_portal_redirects_to_user_dashboard(self):
        """When Student logs in through Main Portal using @ua.edu.ph email or Student ID, redirected to user dashboard."""
        # 1. Login with @ua.edu.ph email
        response_email = self.client.post(reverse('login'), {
            'username': 'john.doe@ua.edu.ph',
            'password': 'Password123!'
        })
        self.assertRedirects(response_email, reverse('dashboard'))
        self.client.logout()

        # 2. Login with numeric Student ID (with hyphen)
        response_id = self.client.post(reverse('login'), {
            'username': '2024-00123',
            'password': 'Password123!'
        })
        self.assertRedirects(response_id, reverse('dashboard'))
        self.client.logout()

        # 3. Login with numeric Student ID (digits only)
        response_digits = self.client.post(reverse('login'), {
            'username': '202400123',
            'password': 'Password123!'
        })
        self.assertRedirects(response_digits, reverse('dashboard'))

    def test_student_login_rejects_non_email_non_numeric_username(self):
        """Main Portal rejects plain non-email usernames or non-@ua.edu.ph emails."""
        # Plain text handle rejected
        resp1 = self.client.post(reverse('login'), {
            'username': 'student_john',
            'password': 'Password123!'
        })
        self.assertEqual(resp1.status_code, 200)
        self.assertContains(resp1, "Invalid login format")
        self.assertFalse(resp1.wsgi_request.user.is_authenticated)

        # Non-UA email rejected
        resp2 = self.client.post(reverse('login'), {
            'username': 'john.doe@gmail.com',
            'password': 'Password123!'
        })
        self.assertEqual(resp2.status_code, 200)
        self.assertContains(resp2, "Invalid login format")
        self.assertFalse(resp2.wsgi_request.user.is_authenticated)

    # -------------------------------------------------------------
    # 2. STUDENT REGISTRATION, DUAL-ID (FRONT & BACK) & DUPLICATION CHECK
    # -------------------------------------------------------------

    def test_registration_requires_ua_institutional_email(self):
        """Non-@ua.edu.ph email addresses must fail validation."""
        test_front = create_test_image('front.jpg')
        test_back = create_test_image('back.jpg')
        response = self.client.post(reverse('register'), {
            'role': 'student',
            'first_name': 'Alice',
            'last_name': 'Smith',
            'email': 'alice@gmail.com',  # Invalid non-institutional email
            'student_id': '2024-99887',
            'phone_number': '09171234567',
            'id_picture': test_front,
            'id_picture_back': test_back,
            'password': 'SecretPassword123!',
            'confirm_password': 'SecretPassword123!'
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "@ua.edu.ph")
        self.assertFalse(User.objects.filter(email='alice@gmail.com').exists())

        # Mobile number is no longer part of registration: form omits it and no phone is stored
        reg_page = self.client.get(reverse('register'))
        self.assertNotContains(reg_page, 'Mobile Number')
        self.assertNotContains(reg_page, 'phone_number')
        self.assertNotContains(reg_page, 'Required for SMS OTP password recovery')
        self.assertContains(reg_page, 'Institutional University Email (@ua.edu.ph)')

    def test_duplicate_student_id_strictly_blocked(self):
        """Duplicate email or ID submissions never overwrite existing accounts; they route to Admin Verifications flagged as DUPLICATE ACCOUNT ATTEMPT."""
        from django.core import mail
        test_front = create_test_image('front.jpg')
        test_back = create_test_image('back.jpg')
        original_pw_hash = self.student_user.password

        # 1. Duplicate registration matching existing student_id '2024-00123'
        response = self.client.post(reverse('register'), {
            'role': 'student',
            'first_name': 'Imposter',
            'last_name': 'User',
            'email': 'imposter@ua.edu.ph',
            'student_id': '2024-00123',  # Duplicate!
            'phone_number': '09171234567',
            'id_picture': test_front,
            'id_picture_back': test_back,
            'password': 'SecretPassword123!',
            'confirm_password': 'SecretPassword123!'
        }, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Institutional Identity Protection:")
        self.assertFalse(User.objects.filter(email='imposter@ua.edu.ph').exists())
        self.student_user.refresh_from_db()
        self.assertEqual(self.student_user.password, original_pw_hash)
        dup1 = DuplicateRegistrationRequest.objects.get(existing_user=self.student_user, status='pending')
        self.assertEqual(dup1.match_reason, 'student_id')

        # 2. Repeated attempt with normalized format '202400123' triggers SuspiciousActivityLog
        response2 = self.client.post(reverse('register'), {
            'role': 'student',
            'first_name': 'Imposter2',
            'last_name': 'User2',
            'email': 'imposter2@ua.edu.ph',
            'student_id': '202400123',  # Same normalized ID!
            'phone_number': '+639171234567',
            'id_picture': create_test_image('front2.jpg'),
            'id_picture_back': create_test_image('back2.jpg'),
            'password': 'SecretPassword123!',
            'confirm_password': 'SecretPassword123!'
        }, follow=True)
        self.assertEqual(response2.status_code, 200)
        self.assertContains(response2, "Institutional Identity Protection:")
        self.assertFalse(User.objects.filter(email='imposter2@ua.edu.ph').exists())
        self.assertTrue(SuspiciousActivityLog.objects.filter(user=self.student_user).exists())

        # 3. Admin sees DUPLICATE IDENTITY FLAG in Verifications and can inspect ID photos
        self.client.login(username='admin_boss', password='Password123!')
        verif_page = self.client.get(reverse('admin_verifications'))
        self.assertEqual(verif_page.status_code, 200)
        self.assertContains(verif_page, 'DUPLICATE IDENTITY FLAG')
        dup_img = self.client.get(reverse('duplicate_id_photo', args=[dup1.id, 'front']))
        self.assertEqual(dup_img.status_code, 200)
        self.assertEqual(dup_img['Content-Type'], 'image/jpeg')

        # 4. Admin rejects dup1 -> original account untouched + security alert email sent
        mail.outbox.clear()
        rej_resp = self.client.post(reverse('verify_duplicate', args=[dup1.id, 'reject']))
        self.assertRedirects(rej_resp, reverse('admin_verifications'))
        dup1.refresh_from_db()
        self.assertEqual(dup1.status, 'rejected')
        self.student_user.refresh_from_db()
        self.assertEqual(self.student_user.password, original_pw_hash)
        self.assertTrue(AuditLog.objects.filter(action='Duplicate Account Rejected').exists())
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(self.student_user.email, mail.outbox[0].to)

        # 5. Admin approves dup2 (same email replacement) -> updates password + sends confirmation email
        dup2 = DuplicateRegistrationRequest.objects.filter(existing_user=self.student_user, status='pending').first()
        mail.outbox.clear()
        app_resp = self.client.post(reverse('verify_duplicate', args=[dup2.id, 'approve']))
        self.assertRedirects(app_resp, reverse('admin_verifications'))
        dup2.refresh_from_db()
        self.assertEqual(dup2.status, 'approved')
        self.student_user.refresh_from_db()
        self.assertTrue(self.student_user.check_password('SecretPassword123!'))
        self.assertTrue(AuditLog.objects.filter(action='Duplicate Account Approved').exists())
        self.assertEqual(len(mail.outbox), 1)

    @patch('core.views.parse_ocr_text')
    def test_registration_ocr_success_with_front_and_back_id(self, mock_ocr):
        """OCR checks back card for Student ID number and front card for student name."""
        def ocr_side_effect(image_file):
            if 'back' in getattr(image_file, 'name', ''):
                return 'official student id: 2024-11223 barcode: ||| ||||'
            return 'republic of the philippines name: maria santos program: bscs'

        mock_ocr.side_effect = ocr_side_effect

        test_front = create_test_image('front_id.jpg')
        test_back = create_test_image('back_id.jpg')

        response = self.client.post(reverse('register'), {
            'role': 'student',
            'first_name': 'Maria',
            'last_name': 'Santos',
            'email': 'maria.santos@ua.edu.ph',
            'student_id': '2024-11223',
            'phone_number': '09171234567',
            'id_picture': test_front,
            'id_picture_back': test_back,
            'password': 'SecretPassword123!',
            'confirm_password': 'SecretPassword123!'
        })
        self.assertRedirects(response, reverse('login'))

        user = User.objects.get(username='maria.santos@ua.edu.ph')
        self.assertTrue(user.is_active)
        self.assertTrue(user.profile.is_verified)
        self.assertTrue(bool(user.profile.id_picture))
        self.assertTrue(bool(user.profile.id_picture_back))

    def test_admin_can_approve_pending_student(self):
        """Admin can approve pending student, activating the account."""
        pending_user = User.objects.create_user(
            username='pending_student',
            email='pending@ua.edu.ph',
            password='Password123!',
            is_active=False
        )
        pending_profile = UserProfile.objects.create(
            user=pending_user,
            student_id='2024-55555',
            is_verified=False
        )

        self.client.login(username='admin_boss', password='Password123!')
        get_resp = self.client.get(reverse('verify_student', args=[pending_profile.id, 'approve']))
        self.assertEqual(get_resp.status_code, 405)
        pending_profile.refresh_from_db()
        self.assertFalse(pending_profile.is_verified)
        response = self.client.post(reverse('verify_student', args=[pending_profile.id, 'approve']))
        self.assertRedirects(response, reverse('admin_verifications'))

        pending_user.refresh_from_db()
        pending_profile.refresh_from_db()
        self.assertTrue(pending_user.is_active)
        self.assertTrue(pending_profile.is_verified)

    def test_admin_can_reject_pending_student(self):
        """When Admin clicks Reject, the student registration record is permanently deleted."""
        reject_user = User.objects.create_user(
            username='reject_student',
            email='reject@ua.edu.ph',
            password='Password123!',
            is_active=False
        )
        reject_profile = UserProfile.objects.create(
            user=reject_user,
            student_id='2024-66666',
            is_verified=False
        )

        self.client.login(username='admin_boss', password='Password123!')
        response = self.client.post(reverse('verify_student', args=[reject_profile.id, 'reject']))
        self.assertRedirects(response, reverse('admin_verifications'))

        self.assertFalse(User.objects.filter(username='reject_student').exists())
        self.assertFalse(UserProfile.objects.filter(id=reject_profile.id).exists())

    # -------------------------------------------------------------
    # 3. INCIDENT REPORTING & PHOTO EVIDENCE TESTS
    # -------------------------------------------------------------

    def test_submit_report_with_photo_and_urgent_flag(self):
        """User can submit report with location, category, photo, description, and urgent flag."""
        self.client.login(username='student_john', password='Password123!')
        test_photo = create_test_image('leak.jpg')

        response = self.client.post(reverse('submit_report'), {
            'location': self.location.id,
            'category': 'Plumbing',
            'description': 'Water leaking rapidly under the 2nd sink.',
            'photo': test_photo,
            'is_urgent': True
        })
        self.assertRedirects(response, reverse('dashboard'))

        report = RestroomReport.objects.filter(user=self.student_user).first()
        self.assertIsNotNone(report)
        self.assertEqual(report.category, 'Plumbing')
        self.assertTrue(report.is_urgent)
        self.assertEqual(report.status, 'Pending')

    def test_submit_report_notifies_admin_email_and_handles_smtp_errors(self):
        """Saving an incident report emails ADMIN_NOTIFICATION_EMAIL (or active staff fallback) and logs SMTP errors without crashing."""
        from django.core import mail
        from django.test import override_settings
        from core.utils import restroom_verified_label

        self.client.login(username='student_john', password='Password123!')
        station_label = restroom_verified_label(self.location)

        # 1. Explicit ADMIN_NOTIFICATION_EMAIL configured
        mail.outbox.clear()
        with override_settings(ADMIN_NOTIFICATION_EMAIL='facilities-admin@ua.edu.ph'):
            resp = self.client.post(reverse('submit_report'), {
                'location': self.location.id,
                'category': 'Plumbing',
                'description': 'Broken faucet spraying water.',
                'photo': create_test_image('faucet.jpg'),
                'is_urgent': True,
            })
        self.assertRedirects(resp, reverse('dashboard'))
        report = RestroomReport.objects.get(description='Broken faucet spraying water.')
        self.assertEqual(len(mail.outbox), 1)
        alert = mail.outbox[0]
        self.assertEqual(alert.to, ['facilities-admin@ua.edu.ph'])
        self.assertEqual(
            alert.subject,
            f"[UA RESTROOMCARE] New Restroom Incident Report \u2013 {station_label}",
        )
        self.assertIn(f"#{report.id}", alert.body)
        self.assertIn(station_label, alert.body)
        self.assertIn('Plumbing', alert.body)
        self.assertIn('Broken faucet spraying water.', alert.body)
        self.assertIn(self.student_user.email, alert.body)
        self.assertIn('Timestamp:', alert.body)
        self.assertIn('https://ua-restroomcare.vercel.app', alert.body)

        # 2. Fallback to active superuser/staff emails when ADMIN_NOTIFICATION_EMAIL is unset
        mail.outbox.clear()
        with override_settings(ADMIN_NOTIFICATION_EMAIL=''):
            resp2 = self.client.post(reverse('submit_report'), {
                'location': self.location.id,
                'category': 'Supplies',
                'description': 'Soap dispenser completely empty.',
                'photo': create_test_image('soap.jpg'),
                'is_urgent': False,
            })
        self.assertRedirects(resp2, reverse('dashboard'))
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(self.admin_user.email, mail.outbox[0].to)

        # 3. SMTP failure is logged via logger.exception and never crashes report submission
        with override_settings(ADMIN_NOTIFICATION_EMAIL='facilities-admin@ua.edu.ph'), \
             patch('core.views.send_mail', side_effect=OSError('SMTP connection refused')), \
             patch('core.views.logger.exception') as mock_log_exc:
            resp3 = self.client.post(reverse('submit_report'), {
                'location': self.location.id,
                'category': 'Cleanliness',
                'description': 'Spilled liquid near entrance.',
                'photo': create_test_image('spill.jpg'),
                'is_urgent': False,
            })
        self.assertRedirects(resp3, reverse('dashboard'))
        self.assertTrue(RestroomReport.objects.filter(description='Spilled liquid near entrance.').exists())
        mock_log_exc.assert_called_once()

    # -------------------------------------------------------------
    # 4. SECURITY, ANTI-SPAM & RATE LIMITING TESTS
    # -------------------------------------------------------------

    def test_duplicate_report_blocked(self):
        """If an active report exists for same location & category, submission is blocked and logged."""
        # Create existing active report
        existing_report = RestroomReport.objects.create(
            user=self.admin_user,
            location=self.location,
            category='Cleanliness',
            description='Floor is dirty.',
            status='In Progress'
        )

        self.client.login(username='student_john', password='Password123!')
        test_photo = create_test_image('mess.jpg')

        response = self.client.post(reverse('submit_report'), {
            'location': self.location.id,
            'category': 'Cleanliness',
            'description': 'Attempting duplicate submission.',
            'photo': test_photo,
            'is_urgent': False
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Duplicate Report Blocked")

        # Verify SuspiciousActivityLog entry
        self.assertTrue(
            SuspiciousActivityLog.objects.filter(
                user=self.student_user,
                reason__icontains="Duplicate report attempted"
            ).exists()
        )

    def test_hourly_rate_limiting_enforced(self):
        """Submitting beyond hourly limit blocks user and records in SuspiciousActivityLog."""
        self.client.login(username='student_john', password='Password123!')

        # Create 3 recent reports for this user
        loc2 = RestroomLocation.objects.create(building='Library', floor='1', room_number='L-101', gender='Male')
        loc3 = RestroomLocation.objects.create(building='Gym', floor='1', room_number='G-102', gender='Male')
        loc4 = RestroomLocation.objects.create(building='Chapel', floor='1', room_number='C-103', gender='Male')

        RestroomReport.objects.create(user=self.student_user, location=loc2, category='Plumbing', description='1')
        RestroomReport.objects.create(user=self.student_user, location=loc3, category='Supplies', description='2')
        RestroomReport.objects.create(user=self.student_user, location=loc4, category='Damaged Fixtures', description='3')

        # 4th submission within 1 hour
        test_photo = create_test_image('4th.jpg')
        response = self.client.post(reverse('submit_report'), {
            'location': self.location.id,
            'category': 'Other',
            'description': 'Spam attempt report',
            'photo': test_photo,
            'is_urgent': False
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Rate Limit Exceeded")

        # Verify SuspiciousActivityLog
        self.assertTrue(
            SuspiciousActivityLog.objects.filter(
                user=self.student_user,
                reason__icontains="Hourly submission limit exceeded"
            ).exists()
        )

    # -------------------------------------------------------------
    # 5. MAINTENANCE MANAGEMENT & ADMINISTRATION TESTS
    # -------------------------------------------------------------

    def test_admin_update_status_with_notes(self):
        """Admin can update report status to Resolved and attach resolution notes."""
        report = RestroomReport.objects.create(
            user=self.student_user,
            location=self.location,
            category='Plumbing',
            description='Pipe leaking.',
            status='Pending'
        )

        self.client.login(username='admin_boss', password='Password123!')
        response = self.client.post(reverse('update_status', args=[report.id]), {
            'status': 'Resolved',
            'resolution_notes': 'Maintenance team replaced the washer valve at 2:30 PM.'
        })
        self.assertRedirects(response, reverse('admin_dashboard'))

        report.refresh_from_db()
        self.assertEqual(report.status, 'Resolved')
        self.assertEqual(report.resolution_notes, 'Maintenance team replaced the washer valve at 2:30 PM.')

        # Verify AuditLog created
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.admin_user,
                action="Report Status Update"
            ).exists()
        )

    def test_admin_resolve_report_emails_reporter_once_and_handles_smtp_errors(self):
        """Transitioning a report to Resolved emails the reporter once with full details, skips duplicates, and logs SMTP errors cleanly."""
        from django.core import mail
        from core.utils import restroom_verified_label

        self.student_user.first_name = 'John'
        self.student_user.last_name = 'Doe'
        self.student_user.save(update_fields=['first_name', 'last_name'])

        report = RestroomReport.objects.create(
            user=self.student_user,
            location=self.location,
            category='Plumbing',
            description='Sink drain clogged.',
            status='Pending',
        )
        station_label = restroom_verified_label(self.location)
        self.client.login(username='admin_boss', password='Password123!')

        # 1. Updating to a non-Resolved status sends no resolution email
        mail.outbox.clear()
        self.client.post(reverse('update_status', args=[report.id]), {
            'status': 'In Progress',
            'resolution_notes': 'Plumber dispatched.',
        })
        self.assertEqual(len(mail.outbox), 0)

        # 2. Transitioning In Progress -> Resolved sends exactly one personalized email
        resp = self.client.post(reverse('update_status', args=[report.id]), {
            'status': 'Resolved',
            'resolution_notes': 'Cleared P-trap and tested drainage.',
        })
        self.assertRedirects(resp, reverse('admin_dashboard'))
        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertEqual(sent.to, [self.student_user.email])
        self.assertEqual(
            sent.subject,
            f"[UA RESTROOMCARE] Your Restroom Incident Report Has Been Resolved \u2013 {station_label}",
        )
        self.assertIn('Hello John Doe,', sent.body)
        self.assertIn(f"#{report.id}", sent.body)
        self.assertIn(station_label, sent.body)
        self.assertIn('Plumbing', sent.body)
        self.assertIn('Status: Resolved', sent.body)
        self.assertIn('Resolution Date/Time:', sent.body)
        self.assertIn('Cleared P-trap and tested drainage.', sent.body)
        self.assertIn('https://ua-restroomcare.vercel.app', sent.body)

        # 3. Duplicate save while already Resolved does NOT spam another email
        self.client.post(reverse('update_status', args=[report.id]), {
            'status': 'Resolved',
            'resolution_notes': 'Updated internal remark.',
        })
        self.assertEqual(len(mail.outbox), 1)

        # 4. SMTP exception is logged via logger.exception and never crashes Admin resolution
        report2 = RestroomReport.objects.create(
            user=self.student_user,
            location=self.location,
            category='Supplies',
            description='No paper towels.',
            status='Pending',
        )
        with patch('core.views.send_mail', side_effect=OSError('SMTP auth failed')), \
             patch('core.views.logger.exception') as mock_log_exc:
            resp2 = self.client.post(reverse('update_status', args=[report2.id]), {
                'status': 'Resolved',
                'resolution_notes': 'Restocked dispenser.',
            })
        self.assertRedirects(resp2, reverse('admin_dashboard'))
        report2.refresh_from_db()
        self.assertEqual(report2.status, 'Resolved')
        mock_log_exc.assert_called_once()

    def test_admin_navigation_control_center_verifications_audit_logs_stays_authenticated(self):
        """Admin navigating across Control Center, Verifications, and Audit Logs remains authenticated without session logout."""
        login_resp = self.client.post(reverse('admin_login'), {
            'username': 'admin_boss',
            'password': 'Password123!'
        })
        self.assertRedirects(login_resp, reverse('admin_dashboard'))

        # 1. Access Admin Control Center
        dashboard_resp = self.client.get(reverse('admin_dashboard'))
        self.assertEqual(dashboard_resp.status_code, 200)
        self.assertContains(dashboard_resp, "Restroom Operations Command")
        self.assertTrue(dashboard_resp.wsgi_request.user.is_authenticated)

        # 2. Access Verifications Portal
        verif_resp = self.client.get(reverse('admin_verifications'))
        self.assertEqual(verif_resp.status_code, 200)
        self.assertContains(verif_resp, "Student &amp; Faculty Identity Verifications")
        self.assertTrue(verif_resp.wsgi_request.user.is_authenticated)

        # 3. Access Audit Logs
        audit_resp = self.client.get(reverse('audit_logs'))
        self.assertEqual(audit_resp.status_code, 200)
        self.assertContains(audit_resp, "System Audit Trail")
        self.assertTrue(audit_resp.wsgi_request.user.is_authenticated)

    def test_admin_verifications_rbac(self):
        """Non-admin student cannot access verifications portal; unauthenticated user is redirected to login."""
        # Unauthenticated access
        unauth_resp = self.client.get(reverse('admin_verifications'))
        self.assertRedirects(unauth_resp, f"{reverse('login')}?next={reverse('admin_verifications')}")

        # Student access is redirected with permission error
        self.client.login(username='student_john', password='Password123!')
        student_resp = self.client.get(reverse('admin_verifications'))
        self.assertRedirects(student_resp, reverse('dashboard'))

    # -------------------------------------------------------------
    # 6. ACCOUNT RECOVERY (PASSWORD RESET) TESTS
    # -------------------------------------------------------------

    def test_password_reset_requires_ua_institutional_email(self):
        """Email OTP recovery sends the 6-digit code only to the registered @ua.edu.ph email, enforces strict 120s expiry, supports resend, and resets password."""
        import re as _re
        from django.core import mail

        # 0. Page no longer asks for a phone number
        page = self.client.get(reverse('password_reset'))
        self.assertContains(page, 'Registered @ua.edu.ph Email')
        self.assertNotContains(page, 'otp_phone_input')

        # 1. Non-institutional email rejected
        bad_fmt = self.client.post(reverse('password_reset'), {'email': 'someone@gmail.com'})
        self.assertEqual(bad_fmt.status_code, 200)
        self.assertContains(bad_fmt, "@ua.edu.ph")
        self.assertEqual(len(mail.outbox), 0)

        # 2. Unregistered @ua.edu.ph email: same generic feedback, no email sent, OTP can never succeed
        unreg = self.client.post(reverse('password_reset'), {'email': 'ghost@ua.edu.ph'}, follow=True)
        self.assertRedirects(unreg, reverse('password_reset_verify'))
        self.assertContains(unreg, 'OTP sent to g***@ua.edu.ph')
        self.assertEqual(len(mail.outbox), 0)

        # 3. Registered student email dispatches 6-digit OTP by email and redirects to verify page
        req_resp = self.client.post(reverse('password_reset'), {'email': 'John.Doe@ua.edu.ph'})
        self.assertRedirects(req_resp, reverse('password_reset_verify'))
        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertEqual(sent.to, ['john.doe@ua.edu.ph'])
        self.assertEqual(sent.subject, '[UA RESTROOMCARE] Password Reset OTP Verification Code')
        self.assertIn('never share this code', sent.body)
        self.assertIn('expires in 2 minutes', sent.body)
        code_match = _re.search(r'code is: (\d{6})', sent.body)
        self.assertIsNotNone(code_match)
        code = code_match.group(1)
        verify_page = self.client.get(reverse('password_reset_verify'))
        self.assertContains(verify_page, 'j***@ua.edu.ph')

        # 4. Simulate expiry (> 120 seconds elapsed) -> strict rejection
        import time as _time
        future_ts = int(_time.time()) + 125
        with patch('core.views.time.time', return_value=future_ts):
            exp_resp = self.client.post(reverse('password_reset_verify'), {
                'otp_code': code,
                'new_password': 'NewStrongPassword123!',
                'confirm_password': 'NewStrongPassword123!',
            })
        self.assertEqual(exp_resp.status_code, 200)
        self.assertContains(exp_resp, "OTP expired after 2 minutes. Please request a new code.")
        self.student_user.refresh_from_db()
        self.assertFalse(self.student_user.check_password('NewStrongPassword123!'))

        # 5. Resend OTP after expiry emails a fresh valid 120s code
        with patch('core.views.time.time', return_value=future_ts):
            resend_resp = self.client.post(reverse('password_reset_resend'))
        self.assertRedirects(resend_resp, reverse('password_reset_verify'))
        self.assertEqual(len(mail.outbox), 2)
        new_code = _re.search(r'code is: (\d{6})', mail.outbox[1].body).group(1)

        # 6. Submitting valid 6-digit OTP within 120s resets password, invalidates OTP, and logs audit event
        with patch('core.views.time.time', return_value=future_ts + 10):
            ok_resp = self.client.post(reverse('password_reset_verify'), {
                'otp_code': new_code,
                'new_password': 'NewStrongPassword123!',
                'confirm_password': 'NewStrongPassword123!',
            })
        self.assertRedirects(ok_resp, reverse('login'))
        self.student_user.refresh_from_db()
        self.assertTrue(self.student_user.check_password('NewStrongPassword123!'))
        self.assertNotIn('email_otp_reset', self.client.session)
        self.assertTrue(AuditLog.objects.filter(action='Password Reset Completed (Email OTP)', actor=self.student_user).exists())

    def test_login_does_not_rewrite_password_hash(self):
        """Logging in must not re-hash the password (would desync sessions across serverless instances)."""
        before = User.objects.get(pk=self.admin_user.pk).password
        self.client.post(reverse('admin_login'), {'username': 'admin_boss', 'password': 'Password123!'})
        after = User.objects.get(pk=self.admin_user.pk).password
        self.assertEqual(before, after)
        self.assertIn('$1500000$', before)

    @patch('core.views.parse_ocr_text', return_value='')
    def test_registration_survives_readonly_filesystem_oserror(self, mock_ocr):
        """If file storage raises OSError (Errno 30 on serverless), registration still completes cleanly."""
        test_front = create_test_image('front_ro.jpg')
        test_back = create_test_image('back_ro.jpg')

        original_create = UserProfile.objects.create
        call_count = {'n': 0}

        def create_with_first_oserror(**kwargs):
            call_count['n'] += 1
            if call_count['n'] == 1 and ('id_picture' in kwargs or 'id_picture_back' in kwargs):
                raise OSError(30, "Read-only file system", "/var/task/media/student_ids")
            return original_create(**kwargs)

        with patch.object(UserProfile.objects, 'create', side_effect=create_with_first_oserror):
            response = self.client.post(reverse('register'), {
                'role': 'student',
                'first_name': 'Carlo',
                'last_name': 'Dizon',
                'email': 'carlo.dizon@ua.edu.ph',
                'student_id': '2024990011',
                'phone_number': '09171234568',
                'id_picture': test_front,
                'id_picture_back': test_back,
                'password': 'SecretPassword123!',
                'confirm_password': 'SecretPassword123!'
            })

        self.assertRedirects(response, reverse('login'))
        self.assertTrue(User.objects.filter(username='carlo.dizon@ua.edu.ph').exists())
        self.assertTrue(UserProfile.objects.filter(student_id='2024990011').exists())


    # -------------------------------------------------------------
    # 8. LOGIN HARDENING, AUDIT TRAIL & SESSION STABILITY
    # -------------------------------------------------------------

    def _make_student(self, username, student_id, role='student', verified=True, active=True):
        user = User.objects.create_user(
            username=username, email=f'{username}@ua.edu.ph', password='Password123!', is_active=active
        )
        UserProfile.objects.create(user=user, role=role, student_id=student_id, is_verified=verified)
        return user

    def test_unregistered_identifier_and_wrong_password_rejected(self):
        before_users = User.objects.count()
        r1 = self.client.post(reverse('login'), {'username': 'ghost@ua.edu.ph', 'password': 'Password123!'})
        self.assertEqual(r1.status_code, 200)
        self.assertFalse(r1.wsgi_request.user.is_authenticated)
        r2 = self.client.post(reverse('login'), {'username': '2099999999', 'password': 'Password123!'})
        self.assertFalse(r2.wsgi_request.user.is_authenticated)
        r3 = self.client.post(reverse('login'), {'username': 'john.doe@ua.edu.ph', 'password': 'WrongPass!'})
        self.assertEqual(r3.status_code, 200)
        self.assertFalse(r3.wsgi_request.user.is_authenticated)
        self.assertEqual(User.objects.count(), before_users)  # nothing auto-created
        self.assertEqual(AuditLog.objects.filter(action='Failed Login Attempt').count(), 3)

    def test_unverified_or_inactive_student_and_professor_cannot_login(self):
        self._make_student('pending_stu', '2025000001', verified=False, active=True)
        self._make_student('pending_prof', '2025000002', role='professor', verified=False, active=True)
        self._make_student('inactive_stu', '2025000003', verified=True, active=False)
        for ident in ('pending_stu@ua.edu.ph', 'pending_prof@ua.edu.ph', '2025000003'):
            resp = self.client.post(reverse('login'), {'username': ident, 'password': 'Password123!'})
            self.assertEqual(resp.status_code, 200, ident)
            self.assertFalse(resp.wsgi_request.user.is_authenticated, ident)
            self.assertContains(resp, 'pending administrative verification')
        # A verified professor is allowed in.
        self._make_student('ok_prof', '2025000004', role='professor', verified=True)
        resp = self.client.post(reverse('login'), {'username': 'ok_prof@ua.edu.ph', 'password': 'Password123!'})
        self.assertRedirects(resp, reverse('dashboard'))

    def test_all_dashboards_require_login(self):
        for name in ('dashboard', 'submit_report', 'admin_dashboard', 'admin_verifications', 'audit_logs', 'security_flags'):
            resp = self.client.get(reverse(name))
            self.assertEqual(resp.status_code, 302, name)
            self.assertIn(reverse('login'), resp.url, name)

    def test_google_oauth_removed_from_login_and_urls(self):
        from django.urls import NoReverseMatch
        with self.assertRaises(NoReverseMatch):
            reverse('google_login')
        self.assertEqual(self.client.post('/google-login/', {'credential': 'x'}).status_code, 404)
        for url in (reverse('login'), reverse('login_alias')):
            page = self.client.get(url)
            self.assertEqual(page.status_code, 200)
            self.assertNotContains(page, 'Sign in with Google')
            self.assertNotContains(page, 'Or continue with')
            self.assertNotContains(page, 'Institutional access restricted to')
            self.assertContains(page, 'Sign In to Portal')

    def test_security_flags_page_and_sidebar_navigation(self):
        flag = SuspiciousActivityLog.objects.create(user=self.student_user, reason='Test security flag XYZ', ip_address='10.0.0.9')
        # Students cannot open the security page
        self.client.login(username='student_john', password='Password123!')
        self.assertEqual(self.client.get(reverse('security_flags')).status_code, 302)
        self.client.logout()

        self.client.login(username='admin_boss', password='Password123!')
        dash = self.client.get(reverse('admin_dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertNotContains(dash, 'Test security flag XYZ')
        self.assertNotContains(dash, 'Suspicious Activity &amp; Security Log')
        # Left sidebar with dropdown links is rendered for admins
        self.assertContains(dash, 'id="adminSidebar"')
        self.assertContains(dash, 'Security &amp; Logs')
        self.assertContains(dash, reverse('security_flags'))
        self.assertContains(dash, reverse('audit_logs'))

        page = self.client.get(reverse('security_flags'))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'Suspicious Activity &amp; Security Log')
        self.assertContains(page, 'Test security flag XYZ')
        self.assertContains(page, '1 Unreviewed Flags')
        self.assertContains(page, reverse('mark_suspicious_reviewed', args=[flag.id]))

        resp = self.client.get(reverse('mark_suspicious_reviewed', args=[flag.id]))
        self.assertRedirects(resp, reverse('security_flags'))
        flag.refresh_from_db()
        self.assertTrue(flag.reviewed)
        self.assertContains(self.client.get(reverse('security_flags')), '0 Unreviewed Flags')

    def test_students_do_not_get_admin_sidebar(self):
        self.client.login(username='student_john', password='Password123!')
        page = self.client.get(reverse('dashboard'))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, 'id="adminSidebar"')

    def test_audit_log_records_sign_in_failed_and_sign_out_with_role(self):
        # Failed (anonymous, unknown account)
        self.client.post(reverse('login'), {'username': 'nobody@ua.edu.ph', 'password': 'x'})
        # Successful student sign-in then sign-out
        self.client.post(reverse('login'), {'username': 'john.doe@ua.edu.ph', 'password': 'Password123!'})
        self.client.get(reverse('logout'))
        # Admin sign-in
        self.client.post(reverse('admin_login'), {'username': 'admin_boss', 'password': 'Password123!'})

        failed = AuditLog.objects.get(action='Failed Login Attempt')
        self.assertEqual(failed.logged_username, 'nobody@ua.edu.ph')
        self.assertEqual(failed.logged_role, 'unregistered')
        self.assertIsNotNone(failed.timestamp)

        sign_in = AuditLog.objects.filter(action='Successful Sign-In', actor=self.student_user).get()
        self.assertEqual(sign_in.logged_username, 'student_john')
        self.assertEqual(sign_in.logged_role, 'student')

        sign_out = AuditLog.objects.get(action='Sign-Out')
        self.assertEqual(sign_out.actor, self.student_user)
        self.assertEqual(sign_out.logged_username, 'student_john')
        self.assertEqual(sign_out.logged_role, 'student')

        admin_in = AuditLog.objects.filter(action='Successful Sign-In', actor=self.admin_user).get()
        self.assertEqual(admin_in.logged_role, 'admin')

    def test_audit_logs_page_lists_newest_first_with_username_and_role(self):
        self.client.post(reverse('login'), {'username': 'older@ua.edu.ph', 'password': 'x'})
        self.client.post(reverse('login'), {'username': 'newer@ua.edu.ph', 'password': 'x'})
        self.client.post(reverse('admin_login'), {'username': 'admin_boss', 'password': 'Password123!'})
        resp = self.client.get(reverse('audit_logs'))
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()
        self.assertLess(content.index('newer@ua.edu.ph'), content.index('older@ua.edu.ph'))
        self.assertContains(resp, 'unregistered')
        self.assertContains(resp, 'Successful Sign-In')
        logs = list(resp.context['logs'])
        self.assertEqual(logs, sorted(logs, key=lambda l: (l.timestamp, l.id), reverse=True))

    def test_admin_session_survives_switching_between_all_admin_pages(self):
        self.client.post(reverse('admin_login'), {'username': 'admin_boss', 'password': 'Password123!'})
        sequence = ['admin_dashboard', 'admin_verifications', 'audit_logs', 'security_flags'] * 4
        for name in sequence:
            resp = self.client.get(reverse(name))
            self.assertEqual(resp.status_code, 200, name)
            self.assertTrue(resp.wsgi_request.user.is_authenticated, name)
        # POST actions in between keep the session too.
        report = RestroomReport.objects.create(
            user=self.student_user, location=self.location, category='Plumbing', description='x'
        )
        resp = self.client.post(reverse('update_status', args=[report.id]), {'status': 'In Progress'}, follow=True)
        self.assertTrue(resp.wsgi_request.user.is_authenticated)
        resp = self.client.get(reverse('audit_logs'))
        self.assertEqual(resp.status_code, 200)

    @patch('core.views.parse_ocr_text')
    def test_registration_uses_email_as_username_and_database_storage_serves_images(self, mock_ocr):
        """Registration without username sets username=email and uploads are persisted & served via StoredFile."""
        def ocr_side_effect(image_file):
            if 'back' in getattr(image_file, 'name', ''):
                return 'official student id: 2024-11223'
            return 'republic of the philippines name: maria santos'

        mock_ocr.side_effect = ocr_side_effect

        response = self.client.post(reverse('register'), {
            'role': 'student',
            'first_name': 'Maria',
            'last_name': 'Santos',
            'email': 'maria.santos@ua.edu.ph',
            'student_id': '2024-11223',
            'phone_number': '+639171234569',
            'id_picture': create_test_image('front_db.jpg'),
            'id_picture_back': create_test_image('back_db.jpg'),
            'password': 'SecretPassword123!',
            'confirm_password': 'SecretPassword123!',
        })
        self.assertRedirects(response, reverse('login'))

        user = User.objects.get(email='maria.santos@ua.edu.ph')
        self.assertEqual(user.username, 'maria.santos@ua.edu.ph')
        self.assertEqual(user.email, 'maria.santos@ua.edu.ph')

        profile = user.profile
        self.assertTrue(StoredFile.objects.filter(name=profile.id_picture.name).exists())
        self.assertTrue(StoredFile.objects.filter(name=profile.id_picture_back.name).exists())
        self.assertTrue(profile.id_picture_data.startswith('data:image/jpeg;base64,'))
        self.assertTrue(profile.id_picture_back_data.startswith('data:image/jpeg;base64,'))
        self.assertEqual(profile.id_front_url, profile.id_picture_data)
        self.assertEqual(profile.id_back_url, profile.id_picture_back_data)

        for url in (profile.id_picture.url, profile.id_picture_back.url):
            self.assertTrue(url.startswith('/media/'))
            img_resp = self.client.get(url)
            self.assertEqual(img_resp.status_code, 200)
            self.assertEqual(img_resp['Content-Type'], 'image/jpeg')

        login_resp = self.client.post(reverse('login'), {
            'username': 'maria.santos@ua.edu.ph',
            'password': 'SecretPassword123!',
        })
        self.assertRedirects(login_resp, reverse('dashboard'))

        report_resp = self.client.post(reverse('submit_report'), {
            'location': self.location.id,
            'category': 'Plumbing',
            'description': 'Leaking faucet in sink',
            'photo': create_test_image('report_evidence.jpg'),
        })
        self.assertRedirects(report_resp, reverse('dashboard'))

        report = RestroomReport.objects.get(user=user)
        self.assertTrue(StoredFile.objects.filter(name=report.photo.name).exists())
        self.assertTrue(report.photo_data.startswith('data:image/jpeg;base64,'))
        self.assertEqual(report.photo_url, report.photo_data)
        self.assertTrue(report.photo.url.startswith('/media/'))
        photo_resp = self.client.get(report.photo.url)
        self.assertEqual(photo_resp.status_code, 200)
        self.assertEqual(photo_resp['Content-Type'], 'image/jpeg')

    def test_image_url_fallback_when_base64_data_absent(self):
        """When base64 data field is empty, .id_front_url, .id_back_url and .photo_url fallback to .url."""
        img = create_test_image('fallback.jpg')
        user = User.objects.create_user('fallback_u', 'fb@ua.edu.ph', 'Password123!')
        profile = UserProfile.objects.create(
            user=user,
            student_id='2024-991122',
            id_picture=img,
            id_picture_back=img,
            id_picture_data=None,
            id_picture_back_data=None
        )
        self.assertTrue(profile.id_front_url.startswith('/media/'))
        self.assertTrue(profile.id_back_url.startswith('/media/'))

        report = RestroomReport.objects.create(
            user=user,
            location=self.location,
            category='Plumbing',
            description='Test fallback',
            photo=img,
            photo_data=None
        )
        self.assertTrue(report.photo_url.startswith('/media/'))

    def test_on_demand_photo_endpoints_and_deferred_list_views(self):
        """List views defer base64 payloads and modals load photos on demand with owner/admin RBAC."""
        from core.utils import compress_image_to_base64

        b64 = compress_image_to_base64(create_test_image('sample.jpg'))
        other_user = User.objects.create_user('other@ua.edu.ph', 'other@ua.edu.ph', 'Password123!')
        other_profile = UserProfile.objects.create(
            user=other_user,
            role='student',
            student_id='2024-888111',
            id_picture_data=b64,
            id_picture_back_data=b64,
            is_verified=False,
        )
        report = RestroomReport.objects.create(
            user=self.student_user,
            location=self.location,
            category='Plumbing',
            description='Slow drain',
            photo_data=b64,
        )

        # Report owner sees deferred dashboard link and can fetch own report photo
        self.client.login(username='student_john', password='Password123!')
        user_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(user_dash.status_code, 200)
        self.assertContains(user_dash, reverse('report_photo', args=[report.id]))
        self.assertNotContains(user_dash, 'data:image/jpeg;base64,')

        own_photo = self.client.get(reverse('report_photo', args=[report.id]))
        self.assertEqual(own_photo.status_code, 200)
        self.assertEqual(own_photo['Content-Type'], 'image/jpeg')
        self.assertIn('max-age=86400', own_photo['Cache-Control'])

        # Student cannot access another user's ID photo
        self.assertEqual(
            self.client.get(reverse('profile_id_photo', args=[other_profile.id, 'front'])).status_code,
            404,
        )
        self.client.logout()

        # Admin dashboard & verifications defer base64 payloads and serve on-demand photos cleanly
        self.client.login(username='admin_boss', password='Password123!')
        for i in range(5):
            RestroomReport.objects.create(
                user=self.student_user,
                location=self.location,
                category='Supplies',
                description=f'Item {i}',
                photo_data=b64,
            )
        with self.assertNumQueries(7):
            admin_dash = self.client.get(reverse('admin_dashboard'))
        self.assertEqual(admin_dash.status_code, 200)
        self.assertContains(admin_dash, reverse('report_photo', args=[report.id]))
        self.assertNotContains(admin_dash, 'data:image/jpeg;base64,')

        admin_photo = self.client.get(reverse('report_photo', args=[report.id]))
        self.assertEqual(admin_photo.status_code, 200)
        self.assertEqual(admin_photo['Content-Type'], 'image/jpeg')

        verif_page = self.client.get(reverse('admin_verifications'))
        self.assertEqual(verif_page.status_code, 200)
        self.assertContains(verif_page, reverse('profile_id_photo', args=[other_profile.id, 'front']))
        self.assertContains(verif_page, reverse('profile_id_photo', args=[other_profile.id, 'back']))
        self.assertNotContains(verif_page, 'data:image/jpeg;base64,')

        for side in ('front', 'back'):
            id_resp = self.client.get(reverse('profile_id_photo', args=[other_profile.id, side]))
            self.assertEqual(id_resp.status_code, 200)
            self.assertEqual(id_resp['Content-Type'], 'image/jpeg')
            self.assertIn('max-age=86400', id_resp['Cache-Control'])


class FacultyRegistrationTests(TestCase):
    """Unified Student / Teacher-Faculty registration, verification and ID login."""

    def _payload(self, **extra):
        data = {
            'first_name': 'Maria', 'last_name': 'Santos',
            'email': 'maria.santos@ua.edu.ph', 'student_id': 'FAC-778899',
            'phone_number': '09175554433',
            'id_picture': create_test_image('front.jpg'), 'id_picture_back': create_test_image('back.jpg'),
            'password': 'SecretPassword123!', 'confirm_password': 'SecretPassword123!',
        }
        data.update(extra)
        return data

    def test_role_is_required(self):
        response = self.client.post(reverse('register'), self._payload())
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(email='maria.santos@ua.edu.ph').exists())
        response = self.client.post(reverse('register'), self._payload(role='admin'))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(email='maria.santos@ua.edu.ph').exists())

    def test_faculty_registration_saves_role_then_admin_approves_and_id_login_works(self):
        from unittest.mock import patch
        with patch('core.views.parse_ocr_text', return_value=''):
            response = self.client.post(reverse('register'), self._payload(role='professor'))
        self.assertEqual(response.status_code, 302)
        user = User.objects.get(username='maria.santos@ua.edu.ph')
        self.assertEqual(user.profile.role, 'professor')
        self.assertFalse(user.profile.is_verified)

        # Unverified faculty cannot log in yet
        resp = self.client.post(reverse('login'), {'username': 'FAC-778899', 'password': 'SecretPassword123!'})
        self.assertFalse(resp.wsgi_request.user.is_authenticated)

        admin = User.objects.create_superuser('boss', 'boss@ua.edu.ph', 'Password123!')
        UserProfile.objects.create(user=admin, role='admin', is_verified=True)
        self.client.login(username='boss', password='Password123!')
        page = self.client.get(reverse('admin_verifications'))
        self.assertContains(page, 'Teacher / Faculty')
        self.assertContains(page, 'Student &amp; Faculty Identity Verifications')
        self.assertContains(page, 'FAC-778899')
        self.client.post(reverse('verify_student', args=[user.profile.id, 'approve']))
        self.client.logout()

        user.refresh_from_db()
        self.assertTrue(user.profile.is_verified)
        # Faculty ID uses non-numeric prefix; digits are matched by the portal's numeric ID resolver
        resp = self.client.post(reverse('login'), {'username': '778899', 'password': 'SecretPassword123!'})
        self.assertTrue(resp.wsgi_request.user.is_authenticated)
        self.client.logout()
        resp = self.client.post(reverse('login'), {'username': 'maria.santos@ua.edu.ph', 'password': 'SecretPassword123!'})
        self.assertTrue(resp.wsgi_request.user.is_authenticated)



class RestroomQRStationTests(TestCase):
    """Admin Printable Restroom QR Stations & authenticated Student/Faculty QR Scanner sync tests."""

    def setUp(self):
        self.admin_user = User.objects.create_superuser(
            username='qr_admin', email='qr_admin@ua.edu.ph', password='Password123!'
        )
        UserProfile.objects.create(user=self.admin_user, role='admin', is_verified=True)

        self.student_user = User.objects.create_user(
            username='qr_student@ua.edu.ph', email='qr_student@ua.edu.ph', password='Password123!'
        )
        UserProfile.objects.create(
            user=self.student_user, role='student', student_id='2025009999', is_verified=True
        )

    def test_default_restrooms_seeding_is_comprehensive_and_idempotent(self):
        from core.utils import DEFAULT_CAMPUS_RESTROOMS, ensure_default_restrooms

        created_first = ensure_default_restrooms()
        self.assertEqual(created_first, len(DEFAULT_CAMPUS_RESTROOMS))
        self.assertEqual(RestroomLocation.objects.count(), len(DEFAULT_CAMPUS_RESTROOMS))

        # Repeat call inserts nothing
        created_second = ensure_default_restrooms()
        self.assertEqual(created_second, 0)
        self.assertEqual(RestroomLocation.objects.count(), len(DEFAULT_CAMPUS_RESTROOMS))

    def test_qr_stations_admin_rbac_and_registry_render(self):
        # Unauthenticated redirects to login
        unauth = self.client.get(reverse('qr_stations'))
        self.assertRedirects(unauth, f"{reverse('login')}?next={reverse('qr_stations')}")

        # Student cannot access Admin QR Stations
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        stu_resp = self.client.get(reverse('qr_stations'))
        self.assertRedirects(stu_resp, reverse('dashboard'))
        self.client.logout()

        # Admin sees comprehensive seeded UA campus restrooms & signed payloads
        self.client.login(username='qr_admin', password='Password123!')
        resp = self.client.get(reverse('qr_stations'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Restroom QR Stations')
        self.assertContains(resp, 'Main Building')
        self.assertContains(resp, 'St. Thomas Aquinas Building')
        self.assertContains(resp, 'College of Information Technology (CIT) Wing')
        self.assertContains(resp, 'University Library')
        self.assertContains(resp, 'University Gymnasium / Covered Court')
        self.assertContains(resp, 'Campus Canteen / Cafeteria')
        self.assertContains(resp, 'Admin &amp; Faculty Lounge')
        self.assertContains(resp, 'All-Gender / PWD Accessible Restroom')
        self.assertContains(resp, '/report/?station=')
        self.assertContains(resp, 'Download PNG')
        self.assertContains(resp, 'Print Single Poster')
        self.assertContains(resp, 'Print All QR Posters')
        self.assertContains(resp, 'aria-label="Delete QR Station"')

    def test_add_custom_restroom_qr_syncs_with_scanner_and_report_form(self):
        from core.utils import build_qr_payload, build_station_code, restroom_display_name, restroom_verified_label

        # Non-admin rejected
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        stu_post = self.client.post(reverse('add_custom_restroom_qr'), {
            'building_floor': 'Engineering Wing - 4th Floor',
            'restroom_type': 'Male',
        })
        self.assertRedirects(stu_post, reverse('dashboard'))
        self.assertFalse(RestroomLocation.objects.filter(building='Engineering Wing').exists())
        self.client.logout()

        # Admin GET not allowed
        self.client.login(username='qr_admin', password='Password123!')
        self.assertEqual(self.client.get(reverse('add_custom_restroom_qr')).status_code, 405)

        # Admin POST creates restroom, logs audit event, and redirects with ?focus=<id>
        post_resp = self.client.post(reverse('add_custom_restroom_qr'), {
            'building_floor': 'Science Building - 3rd Floor',
            'restroom_type': 'Female',
        })
        loc = RestroomLocation.objects.get(building='Science Building', floor='3rd Floor', gender='Female')
        self.assertRedirects(post_resp, f"{reverse('qr_stations')}?focus={loc.pk}")
        self.assertTrue(AuditLog.objects.filter(actor=self.admin_user, action='Restroom QR Created').exists())
        self.client.logout()

        # Logged-in student sees QR-locked report form (no manual Restroom Location label/helper)
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        form_resp = self.client.get(reverse('submit_report'))
        self.assertEqual(form_resp.status_code, 200)
        self.assertNotContains(form_resp, 'Select the campus building, floor, room number, and gender designation.')
        self.assertContains(form_resp, 'Location Required:')
        self.assertContains(form_resp, 'Upload QR Photo')
        self.assertContains(form_resp, 'Scan with Camera')
        self.assertContains(form_resp, reverse('qr_verify'))

        # Both full protected report URL and legacy UARC|... payload verify cleanly
        url_payload = f"https://ua-restroomcare.vercel.app/report/?station={build_station_code(loc)}"
        for payload in (url_payload, build_qr_payload(loc)):
            verify_resp = self.client.post(reverse('qr_verify'), {'payload': payload})
            self.assertEqual(verify_resp.status_code, 200)
            data = verify_resp.json()
            self.assertTrue(data['ok'])
            self.assertEqual(data['location_id'], loc.pk)
            self.assertEqual(data['name'], restroom_display_name(loc))
            self.assertEqual(data['label'], restroom_verified_label(loc))
            self.assertEqual(data['category'], '')

    def test_delete_qr_station_preserves_historical_reports_and_syncs_registry(self):
        from core.utils import (
            QR_INVALID_MESSAGE,
            build_qr_payload,
            build_station_code,
            ensure_default_restrooms,
            restroom_display_name,
        )

        ensure_default_restrooms()
        loc = RestroomLocation.objects.get(room_number='CIT-RR')
        station_name = restroom_display_name(loc)
        station_url = f"https://ua-restroomcare.vercel.app/report/?station={build_station_code(loc)}"
        legacy_payload = build_qr_payload(loc)

        # Create a historical incident report tied to this station
        historical = RestroomReport.objects.create(
            user=self.student_user,
            location=loc,
            category='Plumbing',
            description='Historical sink leak before QR station removal.',
        )

        # Non-admin cannot delete station
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        stu_del = self.client.post(
            reverse('delete_restroom_qr', args=[loc.pk]),
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(stu_del.status_code, 403)
        self.client.logout()

        # Admin removes station via AJAX POST
        self.client.login(username='qr_admin', password='Password123!')
        del_resp = self.client.post(
            reverse('delete_restroom_qr', args=[loc.pk]),
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(del_resp.json()['ok'], True)
        self.assertEqual(del_resp.json()['message'], f"QR station removed: {station_name}.")
        self.assertTrue(AuditLog.objects.filter(actor=self.admin_user, action='Restroom QR Removed').exists())

        # Historical incident report and underlying RestroomLocation row remain 100% intact
        self.assertTrue(RestroomReport.objects.filter(pk=historical.pk).exists())
        historical.refresh_from_db()
        self.assertEqual(historical.location.building, 'College of Information Technology (CIT) Wing')

        # Removed station does NOT reappear in Admin QR Stations and is NOT re-seeded
        self.assertEqual(ensure_default_restrooms(), 0)
        grid_resp = self.client.get(reverse('qr_stations'))
        self.assertNotContains(grid_resp, f'data-id="{loc.pk}"')
        self.client.logout()

        # Removed station is immediately rejected by both /qr-verify/ and /report/?station=
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        for dead_payload in (station_url, legacy_payload):
            v = self.client.post(reverse('qr_verify'), {'payload': dead_payload})
            self.assertEqual(v.status_code, 400)
            self.assertEqual(v.json(), {'ok': False, 'error': QR_INVALID_MESSAGE})
        report_get = self.client.get(f"{reverse('report_station')}?station={build_station_code(loc)}")
        self.assertEqual(report_get.status_code, 200)
        self.assertContains(report_get, QR_INVALID_MESSAGE)

    def test_external_camera_scan_login_next_redirect_auto_verifies_station(self):
        from urllib.parse import quote
        from core.utils import build_station_code, ensure_default_restrooms, restroom_verified_label

        ensure_default_restrooms()
        loc = RestroomLocation.objects.get(room_number='MB-1F-M')
        code = build_station_code(loc)
        target_path = f"{reverse('report_station')}?station={code}"

        # 1. Unauthenticated phone camera scan redirects to login preserving ?next=/report/?station=...
        unauth = self.client.get(target_path)
        expected_login_url = f"{reverse('login')}?next={quote(target_path, safe='/')}"
        self.assertRedirects(unauth, expected_login_url)

        # 2. Login page shows Student/Faculty card immediately (not hidden hero) with hidden next input
        login_page = self.client.get(expected_login_url)
        self.assertEqual(login_page.status_code, 200)
        self.assertNotContains(login_page, 'id="landing_hero_section"')
        self.assertContains(login_page, f'name="next" value="{target_path}"')

        # 3. Successful Student login redirects directly back to /report/?station=<code>
        login_post = self.client.post(reverse('login'), {
            'username': 'qr_student@ua.edu.ph',
            'password': 'Password123!',
            'next': target_path,
        })
        self.assertRedirects(login_post, target_path)

        # 4. Following the redirect auto-populates and locks the verified restroom station
        report_page = self.client.get(target_path)
        self.assertEqual(report_page.status_code, 200)
        self.assertContains(report_page, 'Verified Restroom Location:')
        self.assertContains(report_page, restroom_verified_label(loc))
        self.assertContains(report_page, 'Rescan / Upload Different QR')
        self.assertEqual(report_page.context['verified_station']['id'], loc.pk)
        self.client.logout()

        # 5. External unsafe ?next= URL is ignored and redirected safely to dashboard
        unsafe_login = self.client.post(reverse('login'), {
            'username': 'qr_student@ua.edu.ph',
            'password': 'Password123!',
            'next': 'https://evil.example.com/phish',
        })
        self.assertRedirects(unsafe_login, reverse('dashboard'))

    def test_qr_verify_requires_login_and_rejects_invalid_or_tampered_codes(self):
        from core.utils import (
            QR_INVALID_MESSAGE,
            build_qr_payload,
            build_station_code,
            ensure_default_restrooms,
            restroom_display_name,
            restroom_verified_label,
        )

        ensure_default_restrooms()
        loc = RestroomLocation.objects.first()
        valid_payload = build_qr_payload(loc, category='Plumbing')
        valid_url = f"https://ua-restroomcare.vercel.app/report/?station={build_station_code(loc)}"

        # Unauthenticated POST must redirect to login
        unauth = self.client.post(reverse('qr_verify'), {'payload': valid_payload})
        self.assertEqual(unauth.status_code, 302)
        self.assertIn(reverse('login'), unauth.url)

        # Authenticated student verifies valid legacy payload with category AND new URL format
        self.client.login(username='qr_student@ua.edu.ph', password='Password123!')
        ok_resp = self.client.post(reverse('qr_verify'), {'payload': valid_payload})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.json(), {
            'ok': True,
            'location_id': loc.pk,
            'name': restroom_display_name(loc),
            'label': restroom_verified_label(loc),
            'category': 'Plumbing',
        })

        ok_url_resp = self.client.post(reverse('qr_verify'), {'payload': valid_url})
        self.assertEqual(ok_url_resp.status_code, 200)
        self.assertEqual(ok_url_resp.json()['location_id'], loc.pk)

        # Invalid, external, unsigned, and tampered payloads strictly rejected with exact institutional message
        tampered_sig = valid_payload[:-4] + ('0000' if not valid_payload.endswith('0000') else '1111')
        tampered_loc = valid_payload.replace(f'LOC:{loc.pk}', f'LOC:{loc.pk + 999}')
        tampered_url = f"https://ua-restroomcare.vercel.app/report/?station={loc.pk}-0000000000"
        unsigned_url = f"https://ua-restroomcare.vercel.app/report/?station={loc.pk}"
        bad_payloads = [
            '',
            'https://example.com/random-qr',
            'UARC|LOC:999999|NAME:Fake|CAT:|SIG:deadbeef1234',
            tampered_sig,
            tampered_loc,
            tampered_url,
            unsigned_url,
        ]
        for bad in bad_payloads:
            resp = self.client.post(reverse('qr_verify'), {'payload': bad})
            self.assertEqual(resp.status_code, 400, f"Expected 400 for payload: {bad!r}")
            self.assertEqual(resp.json(), {'ok': False, 'error': QR_INVALID_MESSAGE})
